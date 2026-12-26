package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
	"github.com/armanlife/arman-vpn-client/core/internal/egress"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/psiphon"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// PsiphonLocation is the location prefix that sends all traffic through the
// built-in AI Server (Psiphon engine, chained over WARP only when the network
// itself is not already on WARP). It accepts "psiphon" (default region) or
// "psiphon:CC" (e.g. "psiphon:US", "psiphon:auto").
const PsiphonLocation = "psiphon"

const (
	psiphonReadyWait       = 120 * time.Second
	psiphonDirectReadyWait = 45 * time.Second
	upstreamWarpProbeWait  = 3500 * time.Millisecond
)

var (
	psiphonDir      string
	psiphonChosen   atomic.Bool
	psiphonActive   atomic.Bool
	psiphonStarting atomic.Bool
	psiphonViaWarp  atomic.Bool
	psiphonRegion   atomic.Pointer[string]

	// defaultWarpOnStart defaults the selected server to WARP on app launch
	// (enabled on Android via mobile.Start).
	defaultWarpOnStart atomic.Bool

	// probeUpstreamWarp checks whether the underlying network (e.g. a router
	// running Pani VPN on WARP) is already exiting via Cloudflare WARP.
	probeUpstreamWarp = detectUpstreamWarp
)

func init() {
	def := psiphon.DefaultRegion
	psiphonRegion.Store(&def)
}

// SetDefaultWarpOnStart enables defaulting the startup selection to WARP when
// the WARP engine is available and no Mozilla country change was chosen in
// this session.
func SetDefaultWarpOnStart(on bool) { defaultWarpOnStart.Store(on) }

func currentPsiphonRegion() string {
	if p := psiphonRegion.Load(); p != nil {
		return *p
	}
	return psiphon.DefaultRegion
}

// psiphonOnly reports whether AI Server (Psiphon) is selected for now.
func psiphonOnly() bool {
	return psiphonChosen.Load() && psiphon.Available()
}

func psiphonStatus() psiphon.Info {
	return psiphon.Info{
		Available:  psiphon.Available(),
		Chosen:     psiphonChosen.Load(),
		Active:     psiphonActive.Load(),
		Ready:      psiphon.Default.Ready(),
		Starting:   psiphonStarting.Load(),
		ViaWarp:    psiphonViaWarp.Load(),
		Region:     currentPsiphonRegion(),
		ExitRegion: psiphon.Default.ExitRegion(),
		LastError:  psiphon.Default.LastError(),
	}
}

func parsePsiphonLocation(country string) (ok bool, region string) {
	trimmed := strings.TrimSpace(country)
	lower := strings.ToLower(trimmed)
	if lower == PsiphonLocation {
		return true, currentPsiphonRegion()
	}
	if rest, has := strings.CutPrefix(lower, PsiphonLocation+":"); has {
		return true, psiphon.NormalizeRegion(rest)
	}
	return false, ""
}

// parseCloudflareTraceWarp reports whether a Cloudflare /cdn-cgi/trace body
// indicates traffic is already leaving through Cloudflare WARP.
func parseCloudflareTraceWarp(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "warp=on" || line == "warp=plus" {
			return true
		}
	}
	return false
}

// detectUpstreamWarp sends a short direct request (outside the phone's own
// TUN) to Cloudflare's trace endpoint to detect whether the router/upstream
// network is already running WARP.
func detectUpstreamWarp(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, upstreamWarpProbeWait)
	defer cancel()
	tr := &http.Transport{
		DialContext: egress.ClientDialer(0).DialContext,
		Proxy:       nil,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: upstreamWarpProbeWait}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false
	}
	return parseCloudflareTraceWarp(string(raw))
}

// resetSwitchState cancels any in-flight connect attempt, clears stale
// session/test/exit state, resets wake backoff, and drops idle HTTP
// connections so switching between WARP, AI Server, and Mozilla starts fresh.
func (d *Daemon) resetSwitchState(keepWarp bool) {
	d.mu.Lock()
	d.endConnectLocked()
	d.connectFailure = ""
	d.lastTest = nil
	d.exit = nil
	engine := d.engine
	d.mu.Unlock()

	warpOnlySession.Store(false)
	if !keepWarp {
		warpActive.Store(false)
		warpStarting.Store(false)
	}
	if engine != nil {
		engine.wakeAgainNow()
	}
	if tr := controlplane.Transport(); tr != nil {
		if closer, ok := tr.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
}

// choosePsiphon enables AI Server (with the given region) or leaves it.
func (d *Daemon) choosePsiphon(on bool, region string) error {
	if on && !psiphon.Available() {
		return errors.New("the AI Server engine is not part of this build")
	}
	norm := psiphon.NormalizeRegion(region)
	if on && strings.TrimSpace(region) == "" {
		norm = ""
	}
	prevOn := psiphonChosen.Load()
	prevRegion := currentPsiphonRegion()
	if on == prevOn && (!on || norm == prevRegion) {
		return nil
	}
	wasWarpChosen := warpChosen.Load()
	if on {
		// Leaving explicit WARP-only choice when switching to AI Server.
		warpChosen.Store(false)
		psiphonRegion.Store(&norm)
		psiphonChosen.Store(true)
		logx.Info("AI Server chosen for now region=%q", norm)
	} else {
		psiphonChosen.Store(false)
		psiphonActive.Store(false)
		psiphonStarting.Store(false)
		psiphonViaWarp.Store(false)
		psiphon.Default.Stop()
		logx.Info("AI Server chosen for now=false")
	}
	if on && prevOn && norm != prevRegion {
		psiphonActive.Store(false)
		psiphon.Default.Stop()
	}
	// Keep the local WARP tunnel warm only when moving between WARP and
	// AI Server (and it is already chained over WARP).
	keepWarp := on && (wasWarpChosen || (prevOn && psiphonViaWarp.Load()))
	d.resetSwitchState(keepWarp)
	if err := configureAPIRelay(d.config().Network); err != nil {
		return err
	}
	d.RequestRestart()
	return nil
}

func (d *Daemon) stopPsiphonOnOff() {
	psiphonActive.Store(false)
	psiphonStarting.Store(false)
	psiphonViaWarp.Store(false)
	warpOnlySession.Store(false)
	warpActive.Store(false)
	warpStarting.Store(false)
	psiphon.Default.Stop()
	if !defaultWarpOnStart.Load() && psiphonChosen.Swap(false) {
		logx.Info("AI Server chosen for now=false (turned off)")
	}
	if err := configureAPIRelay(d.config().Network); err != nil {
		logx.Warn("network settings: %v", err)
	}
}

// connectPsiphonDirect tries launching Psiphon directly without starting a
// second WARP tunnel (used when the router/network is already on WARP).
func (d *Daemon) connectPsiphonDirect(ctx context.Context, region string, timeout time.Duration) error {
	if _, err := psiphon.Default.Start(psiphonDir, "", region); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	err := psiphon.Default.WaitReady(wait)
	cancel()
	if err != nil {
		psiphon.Default.Stop()
		return err
	}
	return nil
}

// connectPsiphonOverWarp starts the phone's WARP engine (if available) and
// chains Psiphon through it.
func (d *Daemon) connectPsiphonOverWarp(ctx context.Context, n config.Network, region string) (string, error) {
	var upstreamAddr string
	if warp.Available() {
		warpStarting.Store(true)
		if warp.Default.Address() != "" && !warp.Default.Ready() {
			resetWarp(n, "it has no tunnel")
		}
		addr, err := d.startWarp(ctx)
		if err != nil {
			warpStarting.Store(false)
			return "", fmt.Errorf("WARP (for AI Server) did not start: %w", err)
		}
		wait, cancel := context.WithTimeout(ctx, warpReadyWait)
		err = warp.Default.WaitReady(wait)
		cancel()
		warpStarting.Store(false)
		if err != nil {
			return "", fmt.Errorf("WARP (for AI Server) did not connect: %w", err)
		}
		warpActive.Store(true)
		upstreamAddr = addr
	}

	if _, err := psiphon.Default.Start(psiphonDir, upstreamAddr, region); err != nil {
		return "", err
	}
	wait, cancel := context.WithTimeout(ctx, psiphonReadyWait)
	err := psiphon.Default.WaitReady(wait)
	cancel()
	if err != nil {
		psiphon.Default.Stop()
		return "", fmt.Errorf("AI Server did not connect: %w", err)
	}
	return upstreamAddr, nil
}

// connectPsiphonOnly avoids double WARP (WARP-in-WARP) when the upstream
// network/router is already running Cloudflare WARP; otherwise it chains
// Psiphon over the phone's WARP tunnel.
func (d *Daemon) connectPsiphonOnly(ctx context.Context, e *proxyEngine) (*proxy.Controller, error) {
	n := d.config().Network
	psiphonStarting.Store(true)
	defer psiphonStarting.Store(false)

	region := currentPsiphonRegion()
	upstreamAddr := ""
	usedWarp := false

	routerOnWarp := probeUpstreamWarp(ctx)
	if routerOnWarp {
		logx.Info("AI Server: upstream network is already on WARP; connecting directly to avoid double WARP")
		warpActive.Store(false)
		if err := d.connectPsiphonDirect(ctx, region, psiphonDirectReadyWait); err == nil {
			psiphonViaWarp.Store(false)
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		} else if warp.Available() {
			logx.Warn("AI Server: direct connect over router WARP failed; falling back to local WARP err=%s", logx.Err(err))
			addr, werr := d.connectPsiphonOverWarp(ctx, n, region)
			if werr != nil {
				return nil, werr
			}
			upstreamAddr = addr
			usedWarp = true
			psiphonViaWarp.Store(true)
		} else {
			return nil, fmt.Errorf("AI Server did not connect: %w", err)
		}
	} else {
		addr, err := d.connectPsiphonOverWarp(ctx, n, region)
		if err != nil {
			return nil, err
		}
		upstreamAddr = addr
		usedWarp = upstreamAddr != ""
		psiphonViaWarp.Store(usedWarp)
	}

	psiphonActive.Store(true)
	warpOnlySession.Store(true)
	if err := configureAPIRelay(n); err != nil {
		return nil, err
	}

	exitCode := psiphon.Default.ExitRegion()
	if exitCode == "" {
		exitCode = region
	}
	server := proxy.Candidate{Addr: "psiphon", CountryCode: exitCode, CountryName: "AI Server"}
	target, _ := url.Parse("https://psiphon.invalid:443")
	cfg := e.upstream
	cfg.WarpOnly, cfg.ProxyURL, cfg.Server = true, target, server
	cfg.Failover, cfg.Location, cfg.Fallback, cfg.Accounts, cfg.Auth = nil, nil, nil, nil, nil
	cfg.Pass = &guardian.ProxyPassInfo{
		RawToken:   "psiphon",
		Claims:     guardian.ProxyPassClaims{Exp: time.Now().AddDate(10, 0, 0).Unix()},
		ReceivedAt: time.Now(),
	}
	controller, err := proxy.NewController(cfg)
	if err != nil {
		return nil, err
	}
	e.connected = true
	e.idle.mu.Lock()
	e.selected, e.selectionSource = server, "psiphon_only"
	e.idle.mu.Unlock()
	logx.Info("connected through AI Server region=%q exit=%q via_warp=%t upstream=%q", region, exitCode, usedWarp, upstreamAddr)
	return controller, nil
}

func (d *Daemon) restartPsiphon(change uint64) {
	d.warpRestart.Lock()
	defer d.warpRestart.Unlock()
	if d.networkChanges.Load() != change || !psiphonOnly() {
		return
	}
	logx.Info("AI Server: restarting on the new network")
	psiphon.Default.Stop()
	psiphonActive.Store(false)
	n := d.config().Network
	region := currentPsiphonRegion()

	ctx, cancel := context.WithTimeout(context.Background(), warpReadyWait+psiphonReadyWait)
	defer cancel()

	if probeUpstreamWarp(ctx) {
		logx.Info("AI Server: new network is already on WARP; reconnecting directly")
		warpActive.Store(false)
		warp.Default.Stop()
		if err := d.connectPsiphonDirect(ctx, region, psiphonDirectReadyWait); err == nil {
			psiphonViaWarp.Store(false)
			psiphonActive.Store(true)
			if err := configureAPIRelay(n); err != nil {
				logx.Warn("AI Server: routing through it failed err=%s", logx.Err(err))
			}
			return
		} else {
			logx.Warn("AI Server: direct reconnect failed; trying local WARP err=%s", logx.Err(err))
		}
	}

	if _, err := d.connectPsiphonOverWarp(ctx, n, region); err != nil {
		logx.Warn("AI Server: reconnect failed err=%s", logx.Err(err))
		return
	}
	psiphonViaWarp.Store(warp.Available())
	psiphonActive.Store(true)
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("AI Server: routing through it failed err=%s", logx.Err(err))
	}
}
