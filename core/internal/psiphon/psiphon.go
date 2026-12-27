// Package psiphon runs Psiphon's tunnel core as a separate executable
// (libpsiphon.so on Android) and exposes its SOCKS5 proxy (TCP and UDP) on
// loopback. It follows the same lifecycle pattern as internal/warp: the app
// passes the binary and base config paths via SetBinary and SetConfig before
// starting the daemon.
package psiphon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// DefaultPort is the preferred loopback SOCKS5 port for Psiphon. Another free
// port is picked when it is already taken (keeps clear of WARP's 10830).
const DefaultPort = 10840

// DefaultRegion is used when the user selects Psiphon without choosing a
// specific country code ("US" avoids Meta AI/Muse regional blocks).
const DefaultRegion = "US"

// Regions are the exit regions offered in the app UI ("" means automatic).
var Regions = []string{"US", "GB", "CA", "DE", "NL", "FR", "JP", ""}

var (
	binaryPath atomic.Pointer[string]
	configPath atomic.Pointer[string]
)

// SetBinary sets the path to the Psiphon executable (libpsiphon.so on Android).
func SetBinary(path string) { binaryPath.Store(&path) }

// SetConfig sets the path to the base psiphon_config.json file.
func SetConfig(path string) { configPath.Store(&path) }

// Binary returns the Psiphon binary path (configured via SetBinary, or beside
// the core executable on desktop platforms) and whether it exists.
func Binary() (string, bool) {
	path := ""
	if p := binaryPath.Load(); p != nil && *p != "" {
		path = *p
	} else if exe, err := os.Executable(); err == nil {
		name := "psiphon"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		path = filepath.Join(filepath.Dir(exe), name)
	}
	if path == "" {
		return "", false
	}
	info, err := os.Stat(path)
	return path, err == nil && !info.IsDir()
}

// ConfigPath returns the base config path (configured via SetConfig, beside the
// core executable on Windows/Linux, or in ../Resources on macOS) and whether
// it exists.
func ConfigPath() (string, bool) {
	if p := configPath.Load(); p != nil && *p != "" {
		info, err := os.Stat(*p)
		return *p, err == nil && !info.IsDir()
	}
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	dir := filepath.Dir(exe)
	for _, candidate := range []string{
		filepath.Join(dir, "psiphon_config.json"),
		filepath.Join(dir, "..", "Resources", "psiphon_config.json"),
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, true
		}
	}
	return "", false
}

// Available reports whether both the Psiphon executable and base config exist.
func Available() bool {
	_, binOK := Binary()
	_, cfgOK := ConfigPath()
	return binOK && cfgOK
}

// NormalizeRegion normalizes an egress region argument ("auto" -> "",
// trimmed uppercase ISO code otherwise).
func NormalizeRegion(region string) string {
	r := strings.TrimSpace(strings.ToUpper(region))
	if r == "AUTO" || r == "ANY" {
		return ""
	}
	if len(r) == 2 && r[0] >= 'A' && r[0] <= 'Z' && r[1] >= 'A' && r[1] <= 'Z' {
		return r
	}
	return ""
}

// BuildConfig merges the base psiphon_config.json object with runtime options.
// When upstreamSOCKS is non-empty, Psiphon chains through it with a capped
// worker pool so it does not overwhelm the underlying WARP/MASQUE tunnel.
func BuildConfig(base []byte, dataDir, socksAddr, region, upstreamSOCKS string) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(base, &cfg); err != nil {
		return nil, fmt.Errorf("base psiphon config: %w", err)
	}
	if cfg == nil {
		return nil, errors.New("base psiphon config must be a JSON object")
	}
	cfg["DataRootDirectory"] = dataDir
	cfg["EgressRegion"] = NormalizeRegion(region)
	cfg["BpbSocksListen"] = socksAddr
	cfg["BpbDnsListen"] = ""
	cfg["ClientPlatform"] = runtime.GOOS + "_pani_vpn"
	if upstreamSOCKS != "" {
		if !strings.Contains(upstreamSOCKS, "://") {
			upstreamSOCKS = "socks5://" + upstreamSOCKS
		}
		cfg["UpstreamProxyURL"] = upstreamSOCKS
		cfg["ConnectionWorkerPoolSize"] = 8
		cfg["ConnectionWorkerPoolMaxSize"] = 8
	} else {
		delete(cfg, "UpstreamProxyURL")
		delete(cfg, "ConnectionWorkerPoolSize")
		delete(cfg, "ConnectionWorkerPoolMaxSize")
	}
	return json.Marshal(cfg)
}

// Default is the process-wide Psiphon engine.
var Default = &Engine{}

// Info is a snapshot of the Psiphon engine's state for the API and UI.
type Info struct {
	Available  bool   `json:"available"`
	Chosen     bool   `json:"chosen,omitempty"`
	Active     bool   `json:"active"`
	Ready      bool   `json:"ready"`
	Starting   bool   `json:"starting,omitempty"`
	ViaWarp    bool   `json:"via_warp,omitempty"`
	Region     string `json:"region"`
	ExitRegion string `json:"exit_region,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

// Engine manages one running Psiphon subprocess.
type Engine struct {
	mu       sync.Mutex
	addr     string
	region   string
	upstream string
	cancel   context.CancelFunc
	stdin    io.WriteCloser
	done     chan struct{}
	ready    atomic.Bool
	readyCh  chan struct{}

	infoMu     sync.Mutex
	exitRegion string
	lastError  string
	connected  bool
}

// Address returns the SOCKS5 address while running, or "" otherwise.
func (e *Engine) Address() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addr
}

// Ready reports whether Psiphon has an active tunnel.
func (e *Engine) Ready() bool { return e.ready.Load() }

// ExitRegion returns the connected server's country code reported by Psiphon.
func (e *Engine) ExitRegion() string {
	e.infoMu.Lock()
	defer e.infoMu.Unlock()
	return e.exitRegion
}

// LastError returns the most recent error reported by Psiphon.
func (e *Engine) LastError() string {
	e.infoMu.Lock()
	defer e.infoMu.Unlock()
	return e.lastError
}

// Start launches the Psiphon subprocess if not already running with the same
// region and upstream proxy.
func (e *Engine) Start(dataDir, upstreamSOCKS, region string) (string, error) {
	bin, ok := Binary()
	if !ok {
		return "", errors.New("Psiphon engine is not part of this build")
	}
	cfgPath, ok := ConfigPath()
	if !ok {
		return "", errors.New("Psiphon base config is missing")
	}
	base, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", fmt.Errorf("reading Psiphon base config: %w", err)
	}
	normRegion := NormalizeRegion(region)

	e.mu.Lock()
	if e.addr != "" && e.region == normRegion && e.upstream == upstreamSOCKS {
		addr := e.addr
		e.mu.Unlock()
		return addr, nil
	}
	e.mu.Unlock()

	e.Stop()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", fmt.Errorf("creating Psiphon data dir: %w", err)
	}
	addr, err := pickPort(DefaultPort)
	if err != nil {
		return "", err
	}
	rawCfg, err := BuildConfig(base, dataDir, addr, normRegion, upstreamSOCKS)
	if err != nil {
		return "", err
	}
	runtimeCfg := filepath.Join(dataDir, "config.json")
	if err := os.WriteFile(runtimeCfg, rawCfg, 0o600); err != nil {
		return "", fmt.Errorf("writing Psiphon config: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "-config", runtimeCfg)
	cmd.Dir = dataDir
	cmd.Env = engineEnv(bin)
	hideWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return "", err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return "", err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		cancel()
		return "", fmt.Errorf("starting Psiphon: %w", err)
	}

	readyCh := make(chan struct{})
	done := make(chan struct{})

	e.mu.Lock()
	e.addr = addr
	e.region = normRegion
	e.upstream = upstreamSOCKS
	e.cancel = cancel
	e.stdin = stdin
	e.done = done
	e.readyCh = readyCh
	e.ready.Store(false)
	e.mu.Unlock()

	e.infoMu.Lock()
	e.exitRegion = ""
	e.lastError = ""
	e.connected = false
	e.infoMu.Unlock()

	logx.Info("Psiphon: started listen=%s region=%q upstream=%q", addr, normRegion, upstreamSOCKS)

	var once sync.Once
	markReady := func() {
		once.Do(func() { close(readyCh) })
	}

	go e.drainStderr(stderr)
	go e.follow(stdout, markReady)
	go func() {
		err := cmd.Wait()
		e.ready.Store(false)
		e.mu.Lock()
		if e.done == done {
			e.addr = ""
			e.stdin = nil
			e.cancel = nil
		}
		e.mu.Unlock()
		if err != nil && ctx.Err() == nil {
			logx.Warn("Psiphon: exited err=%s", logx.Err(err))
		} else {
			logx.Info("Psiphon: stopped")
		}
		close(done)
	}()

	return addr, nil
}

// WaitReady blocks until Psiphon opens a tunnel, exits, or ctx expires.
func (e *Engine) WaitReady(ctx context.Context) error {
	e.mu.Lock()
	readyCh := e.readyCh
	done := e.done
	addr := e.addr
	e.mu.Unlock()
	if e.ready.Load() && addr != "" {
		return nil
	}
	if readyCh == nil || done == nil {
		return errors.New("Psiphon is not running")
	}
	select {
	case <-readyCh:
		return nil
	case <-done:
		if msg := e.LastError(); msg != "" {
			return errors.New(msg)
		}
		return errors.New("Psiphon exited before connecting")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stop terminates the Psiphon subprocess cleanly by closing stdin first.
func (e *Engine) Stop() {
	e.mu.Lock()
	stdin := e.stdin
	cancel := e.cancel
	done := e.done
	e.addr = ""
	e.stdin = nil
	e.cancel = nil
	e.ready.Store(false)
	e.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	if done == nil {
		if cancel != nil {
			cancel()
		}
		return
	}
	select {
	case <-done:
	case <-time.After(800 * time.Millisecond):
		if cancel != nil {
			cancel()
		}
		select {
		case <-done:
		case <-time.After(1 * time.Second):
		}
	}
}

func (e *Engine) drainStderr(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			logx.Debug("Psiphon stderr: %s", line)
		}
	}
}

func (e *Engine) follow(r io.Reader, markReady func()) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		e.handleLine(line, markReady)
	}
}

func (e *Engine) handleLine(line string, markReady func()) {
	if strings.HasPrefix(line, `{"event"`) {
		var ev struct {
			Event   string `json:"event"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			return
		}
		switch ev.Event {
		case "ready":
			e.ready.Store(true)
			e.infoMu.Lock()
			e.connected = true
			e.lastError = ""
			e.infoMu.Unlock()
			logx.Info("Psiphon: ready exit_region=%q", e.ExitRegion())
			markReady()
		case "error":
			e.infoMu.Lock()
			e.lastError = ev.Message
			e.infoMu.Unlock()
			logx.Warn("Psiphon: error=%s", ev.Message)
		}
		return
	}

	var notice struct {
		Type string         `json:"noticeType"`
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal([]byte(line), &notice) != nil {
		return
	}
	switch notice.Type {
	case "ConnectedServerRegion":
		if region, _ := notice.Data["region"].(string); region != "" {
			e.infoMu.Lock()
			e.exitRegion = strings.ToUpper(region)
			e.infoMu.Unlock()
			logx.Info("Psiphon: connected region=%s", strings.ToUpper(region))
		}
	case "Tunnels":
		count, _ := notice.Data["count"].(float64)
		e.infoMu.Lock()
		wasConnected := e.connected
		e.infoMu.Unlock()
		if count > 0 {
			e.ready.Store(true)
			if !wasConnected {
				e.infoMu.Lock()
				e.connected = true
				e.infoMu.Unlock()
			}
			markReady()
		} else if wasConnected {
			e.ready.Store(false)
			logx.Warn("Psiphon: tunnel lost; reconnecting")
		}
	}
}

func engineEnv(bin string) []string {
	env := os.Environ()
	if runtime.GOOS == "android" {
		env = append(env, "LD_LIBRARY_PATH="+filepath.Dir(bin), "GODEBUG=netdns=go")
	}
	return env
}

func pickPort(preferred int) (string, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", preferred)
	if ln, err := net.Listen("tcp", addr); err == nil {
		_ = ln.Close()
		return addr, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer ln.Close()
	return ln.Addr().String(), nil
}
