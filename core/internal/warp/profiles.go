package warp

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// NetworkProfile stores the exact PattNG-style winning WARP connection
// parameters for one network key (e.g. "cell:43211", "wifi:192.168.1.1").
type NetworkProfile struct {
	Transport string    `json:"transport"`            // "h3" or "h2"
	Endpoint  string    `json:"endpoint"`             // "ip:port"
	SNI       string    `json:"sni,omitempty"`        // single winning SNI
	Opener    string    `json:"opener,omitempty"`     // "stun", "quic-v2", "off", or ""
	FailCount int       `json:"fail_count,omitempty"` // consecutive reconnect failures
	Updated   time.Time `json:"updated"`
}

const (
	profilesFile       = "profiles.json"
	profileMaxAge      = 30 * 24 * time.Hour
	profileMaxFailures = 2
	lastConnFile       = "aether-masque-lastconn.toml"
	fastProfileTimeout = 9 * time.Second
	cellularHedgeDelay = 5 * time.Second
	wifiHedgeDelay     = 4 * time.Second
)

var profilesMu sync.Mutex

type savedProfiles struct {
	Profiles map[string]NetworkProfile `json:"profiles"`
}

func readProfilesLocked(dir string) map[string]NetworkProfile {
	var s savedProfiles
	if raw, err := os.ReadFile(filepath.Join(dir, profilesFile)); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	if s.Profiles == nil {
		s.Profiles = map[string]NetworkProfile{}
	}
	return s.Profiles
}

func writeProfilesLocked(dir string, m map[string]NetworkProfile) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	raw, err := json.MarshalIndent(savedProfiles{Profiles: m}, "", "  ")
	if err != nil {
		return
	}
	path := filepath.Join(dir, profilesFile)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(path)
			if os.Rename(tmp, path) != nil {
				_ = os.Remove(tmp)
			}
		}
	}
}

func loadProfile(dir, key string) (NetworkProfile, bool) {
	if dir == "" || key == "" {
		return NetworkProfile{}, false
	}
	profilesMu.Lock()
	defer profilesMu.Unlock()
	p, ok := readProfilesLocked(dir)[key]
	if !ok || p.Endpoint == "" || (p.Transport != "h3" && p.Transport != "h2") {
		return NetworkProfile{}, false
	}
	if !p.Updated.IsZero() && time.Since(p.Updated) > profileMaxAge {
		return NetworkProfile{}, false
	}
	return p, true
}

func saveProfile(dir, key string, p NetworkProfile) {
	if dir == "" || key == "" || p.Endpoint == "" || (p.Transport != "h3" && p.Transport != "h2") {
		return
	}
	profilesMu.Lock()
	defer profilesMu.Unlock()
	m := readProfilesLocked(dir)
	now := time.Now()
	p.FailCount = 0
	p.Updated = now
	m[key] = p
	for k, v := range m {
		if !v.Updated.IsZero() && now.Sub(v.Updated) > profileMaxAge {
			delete(m, k)
		}
	}
	writeProfilesLocked(dir, m)
}

// recordProfileFailure increments a saved profile's consecutive failure count
// and deletes it only after profileMaxFailures misses, so a single transient
// handshake drop does not erase a working profile.
func recordProfileFailure(dir, key string) (deleted bool, fails int) {
	if dir == "" || key == "" {
		return false, 0
	}
	profilesMu.Lock()
	defer profilesMu.Unlock()
	m := readProfilesLocked(dir)
	p, ok := m[key]
	if !ok {
		return false, 0
	}
	p.FailCount++
	fails = p.FailCount
	if p.FailCount >= profileMaxFailures {
		delete(m, key)
		deleted = true
	} else {
		m[key] = p
	}
	writeProfilesLocked(dir, m)
	return deleted, fails
}

func deleteProfile(dir, key string) {
	if dir == "" || key == "" {
		return
	}
	profilesMu.Lock()
	defer profilesMu.Unlock()
	m := readProfilesLocked(dir)
	if _, ok := m[key]; !ok {
		return
	}
	delete(m, key)
	writeProfilesLocked(dir, m)
}

// isolatedWorkDir returns <baseDir>/<sub> and ensures aether-masque.toml is
// copied there atomically when available in baseDir, so concurrent H3 and H2
// Aether processes never overwrite the same aether-masque-lastconn.toml.
func isolatedWorkDir(baseDir, sub string) (string, error) {
	workDir := filepath.Join(baseDir, sub)
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", err
	}
	src := filepath.Join(baseDir, identityFile)
	dst := filepath.Join(workDir, identityFile)
	if sInfo, err := os.Stat(src); err == nil && sInfo.Size() > 0 {
		dInfo, dErr := os.Stat(dst)
		if dErr != nil || dInfo.Size() == 0 || sInfo.ModTime().After(dInfo.ModTime()) {
			_ = copyFileAtomic(src, dst)
		}
	}
	return workDir, nil
}

// syncIdentityBack copies a newly registered aether-masque.toml from an
// isolated scan directory back to baseDir if baseDir does not have one yet.
func syncIdentityBack(baseDir, workDir string) {
	if baseDir == workDir {
		return
	}
	dst := filepath.Join(baseDir, identityFile)
	if info, err := os.Stat(dst); err == nil && info.Size() > 0 {
		return
	}
	src := filepath.Join(workDir, identityFile)
	if info, err := os.Stat(src); err == nil && info.Size() > 0 {
		_ = copyFileAtomic(src, dst)
	}
}

// clearLastConn removes any stale aether-masque-lastconn.toml inside workDir
// so a fresh smart scan does not stall verifying dead cached gateways.
func clearLastConn(workDir string) {
	_ = os.Remove(filepath.Join(workDir, lastConnFile))
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = io.Copy(tmp, in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o600)
	}
	if err == nil {
		if rErr := os.Rename(tmpName, dst); rErr != nil {
			_ = os.Remove(dst)
			err = os.Rename(tmpName, dst)
		}
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}

// readLastConnProfile reads the winning peer, SNI, and opener that Aether
// v2.5.4 saved into <workDir>/aether-masque-lastconn.toml.
func readLastConnProfile(workDir string) (endpoint, sni, opener string) {
	raw, err := os.ReadFile(filepath.Join(workDir, lastConnFile))
	if err != nil {
		return "", "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = unquoteTOML(v)
		switch strings.TrimSpace(k) {
		case "peer":
			endpoint = v
		case "sni":
			sni = v
		case "opener":
			opener = v
		}
	}
	return endpoint, sni, opener
}

func unquoteTOML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return ""
}

// smartScanSNIs returns the ordered SNI list for a fresh smart scan without
// blocking on HTTP or TCP probes. The built-in order (chatgpt.com first) leads
// because Aether sends ~75% of H3 probes with the first name.
func smartScanSNIs(dir string) []string {
	var own []string
	for _, w := range evasion.Tunnels() {
		if names := wayNames(w); len(names) > 0 {
			own = names
			break
		}
	}
	sniMu.Lock()
	cached := readSNI(dir).Names
	sniMu.Unlock()
	return sniOrder("", own, cached)
}

// profileArgs builds PattNG-aligned Aether CLI flags for either a saved
// --peer fast-reconnect (peer != "") or a fresh smart scan (peer == "").
func profileArgs(addr, transport, sni, opener, peer, scan, ip string) []string {
	if ip == "" {
		ip = "v4"
	}
	args := []string{"--masque"}
	if transport == "h3" {
		args = append(args, "--h3")
	} else {
		args = append(args, "--h2")
	}
	args = append(args, "--bind", addr)
	if peer == "" && scan != "" {
		args = append(args, "--scan", scan)
	}
	args = append(args, "--ip", ip)
	if peer != "" && sni != "" {
		args = append(args, "--masque-sni", sni)
	}
	if transport == "h3" && opener != "" {
		args = append(args, "--opener", opener)
	}
	if peer != "" {
		args = append(args, "--peer", peer)
	}
	args = append(args, "--quick-reconnect")
	return args
}

// profileEnv builds the Aether environment for one PattNG-style run.
// HTTP/3 uses Aether's default MTU (NO AETHER_MASQUE_MTU=1280); HTTP/2 sets
// AETHER_MASQUE_MTU=1280. Any explicit user opts override defaults.
func profileEnv(transport, sniList string, opts Options) []string {
	env := []string{"AETHER_QUICK_RECONNECT=1"}
	if transport == "h2" && opts.MTU == 0 {
		env = append(env, "AETHER_MASQUE_MTU=1280")
	}
	if sniList != "" && opts.SNI == "" {
		env = append(env, sniEnv+"="+sniList)
	}
	if opts.Fingerprint == "" {
		env = append(env, Fingerprints["chrome"]...)
	}
	env = append(env, opts.env()...)
	return env
}

// smartScanPlan chooses the primary/fallback transport order and hedge delay
// for the current offline network kind (0 ms, no HTTP).
func smartScanPlan(kind string) (primary, secondary string, delay time.Duration) {
	if kind == "cellular" {
		return "h3", "h2", cellularHedgeDelay
	}
	return "h2", "h3", wifiHedgeDelay
}

func wayNameForTransport(transport string) string {
	if transport == "h3" {
		return "h3-stun"
	}
	return "sni"
}

func defaultScanForTransport(transport string) string {
	if transport == "h3" {
		return "balanced"
	}
	return "turbo"
}

func defaultOpenerForTransport(transport string) string {
	if transport == "h3" {
		return "stun"
	}
	return ""
}
