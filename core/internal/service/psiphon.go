package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/psiphon"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// PsiphonLocation is the location prefix that sends all traffic through the
// built-in Psiphon engine (chained over WARP when available). It accepts
// "psiphon" (default region) or "psiphon:CC" (e.g. "psiphon:US", "psiphon:auto").
const PsiphonLocation = "psiphon"

const psiphonReadyWait = 120 * time.Second

var (
	psiphonDir      string
	psiphonChosen   atomic.Bool
	psiphonActive   atomic.Bool
	psiphonStarting atomic.Bool
	psiphonRegion   atomic.Pointer[string]
)

func init() {
	def := psiphon.DefaultRegion
	psiphonRegion.Store(&def)
}

func currentPsiphonRegion() string {
	if p := psiphonRegion.Load(); p != nil {
		return *p
	}
	return psiphon.DefaultRegion
}

// psiphonOnly reports whether Psiphon is the selected exit mode for now.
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

// choosePsiphon enables Psiphon (with the given region) or leaves it.
func (d *Daemon) choosePsiphon(on bool, region string) error {
	if on && !psiphon.Available() {
		return errors.New("the Psiphon engine is not part of this build")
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
	if on {
		// Leaving explicit WARP-only choice when switching to Psiphon.
		warpChosen.Store(false)
		psiphonRegion.Store(&norm)
		psiphonChosen.Store(true)
		logx.Info("Psiphon chosen for now region=%q", norm)
	} else {
		psiphonChosen.Store(false)
		psiphonActive.Store(false)
		psiphon.Default.Stop()
		logx.Info("Psiphon chosen for now=false")
	}
	if err := configureAPIRelay(d.config().Network); err != nil {
		return err
	}
	if on && prevOn && norm != prevRegion {
		psiphonActive.Store(false)
		psiphon.Default.Stop()
	}
	d.mu.Lock()
	d.connectFailure = ""
	d.mu.Unlock()
	d.RequestRestart()
	return nil
}

func (d *Daemon) stopPsiphonOnOff() {
	psiphonActive.Store(false)
	psiphonStarting.Store(false)
	psiphon.Default.Stop()
	if psiphonChosen.Swap(false) {
		logx.Info("Psiphon chosen for now=false (turned off)")
		if err := configureAPIRelay(d.config().Network); err != nil {
			logx.Warn("network settings: %v", err)
		}
	}
}

// connectPsiphonOnly brings up WARP (when available) as the transport under
// Psiphon, then starts Psiphon and routes every tunnel through its SOCKS5 proxy.
func (d *Daemon) connectPsiphonOnly(ctx context.Context, e *proxyEngine) (*proxy.Controller, error) {
	n := d.config().Network
	psiphonStarting.Store(true)
	defer psiphonStarting.Store(false)

	var upstreamAddr string
	if warp.Available() {
		warpStarting.Store(true)
		if warp.Default.Address() != "" && !warp.Default.Ready() {
			resetWarp(n, "it has no tunnel")
		}
		addr, err := d.startWarp(ctx)
		if err != nil {
			warpStarting.Store(false)
			return nil, fmt.Errorf("WARP (for Psiphon) did not start: %w", err)
		}
		wait, cancel := context.WithTimeout(ctx, warpReadyWait)
		err = warp.Default.WaitReady(wait)
		cancel()
		warpStarting.Store(false)
		if err != nil {
			return nil, fmt.Errorf("WARP (for Psiphon) did not connect: %w", err)
		}
		warpActive.Store(true)
		upstreamAddr = addr
	}

	region := currentPsiphonRegion()
	if _, err := psiphon.Default.Start(psiphonDir, upstreamAddr, region); err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, psiphonReadyWait)
	err := psiphon.Default.WaitReady(wait)
	cancel()
	if err != nil {
		psiphon.Default.Stop()
		return nil, fmt.Errorf("Psiphon did not connect: %w", err)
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
	server := proxy.Candidate{Addr: "psiphon", CountryCode: exitCode, CountryName: "Psiphon"}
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
	logx.Info("connected through Psiphon region=%q exit=%q upstream=%q", region, exitCode, upstreamAddr)
	return controller, nil
}

func (d *Daemon) restartPsiphon(change uint64) {
	d.warpRestart.Lock()
	defer d.warpRestart.Unlock()
	if d.networkChanges.Load() != change || !psiphonOnly() {
		return
	}
	logx.Info("Psiphon: restarting on the new network")
	psiphon.Default.Stop()
	var upstreamAddr string
	if warp.Available() {
		warp.Default.Stop()
		ctx, cancel := context.WithTimeout(context.Background(), warpReadyWait)
		addr, err := d.startWarp(ctx)
		if err == nil {
			err = warp.Default.WaitReady(ctx)
		}
		cancel()
		if err != nil {
			logx.Warn("Psiphon: WARP restart failed err=%s", logx.Err(err))
			return
		}
		upstreamAddr = addr
	}
	if _, err := psiphon.Default.Start(psiphonDir, upstreamAddr, currentPsiphonRegion()); err != nil {
		logx.Warn("Psiphon: restart failed err=%s", logx.Err(err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), psiphonReadyWait)
	err := psiphon.Default.WaitReady(ctx)
	cancel()
	if err != nil {
		logx.Warn("Psiphon: did not reconnect err=%s", logx.Err(err))
		return
	}
	psiphonActive.Store(true)
	if err := configureAPIRelay(d.config().Network); err != nil {
		logx.Warn("Psiphon: routing through it failed err=%s", logx.Err(err))
	}
}
