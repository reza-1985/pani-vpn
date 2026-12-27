package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

func TestParseCloudflareTraceWarp(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"warp_on", "fl=123f\nloc=IR\nwarp=on\ngateway=off\n", true},
		{"warp_plus", "fl=123f\nloc=US\nwarp=plus\n", true},
		{"warp_off", "fl=123f\nloc=IR\nwarp=off\n", false},
		{"upstream_vpn_us", "fl=123f\nloc=US\nwarp=off\n", true},
		{"upstream_vpn_de", "fl=123f\nloc=DE\nwarp=off\n", true},
		{"unknown_loc", "fl=123f\nloc=XX\nwarp=off\n", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		if got := parseCloudflareTraceWarp(tc.body); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestResetSwitchState(t *testing.T) {
	d := &Daemon{
		connectFailure: "warp",
		lastTest:       nil,
	}
	warpOnlySession.Store(true)
	warpActive.Store(true)
	warpStarting.Store(true)

	d.resetSwitchState(true)
	if warpOnlySession.Load() {
		t.Fatal("expected warpOnlySession to be cleared")
	}
	if d.connectFailure != "" {
		t.Fatalf("expected connectFailure cleared, got %q", d.connectFailure)
	}
	if !warpActive.Load() {
		t.Fatal("expected warpActive kept when keepWarp=true")
	}

	d.resetSwitchState(false)
	if warpActive.Load() || warpStarting.Load() {
		t.Fatal("expected warpActive and warpStarting cleared when keepWarp=false")
	}
}

func TestStopPsiphonOnOffPreservesSelection(t *testing.T) {
	prevDefault := defaultWarpOnStart.Load()
	prevChosen := psiphonChosen.Load()
	t.Cleanup(func() {
		defaultWarpOnStart.Store(prevDefault)
		psiphonChosen.Store(prevChosen)
	})
	d := &Daemon{}

	defaultWarpOnStart.Store(true)
	psiphonChosen.Store(true)
	psiphonActive.Store(true)
	psiphonViaWarp.Store(true)
	warpOnlySession.Store(true)
	warpActive.Store(true)
	warpStarting.Store(true)

	d.stopPsiphonOnOff()
	if !psiphonChosen.Load() {
		t.Fatal("expected psiphonChosen to stay true on Android disconnect")
	}
	if psiphonActive.Load() || psiphonViaWarp.Load() || warpOnlySession.Load() || warpActive.Load() || warpStarting.Load() {
		t.Fatal("expected runtime flags cleared on disconnect")
	}

	defaultWarpOnStart.Store(false)
	d.stopPsiphonOnOff()
	if !psiphonChosen.Load() {
		t.Fatal("expected psiphonChosen preserved on disconnect regardless of defaultWarpOnStart")
	}
}

func TestConfigureAPIRelayKeepsWarpActiveInWarpOnlySession(t *testing.T) {
	prevLast := lastWarpOnly.Load()
	prevActive := warpActive.Load()
	prevSession := warpOnlySession.Load()
	prevChosen := warpChosen.Load()
	t.Cleanup(func() {
		lastWarpOnly.Store(prevLast)
		warpActive.Store(prevActive)
		warpOnlySession.Store(prevSession)
		warpChosen.Store(prevChosen)
	})

	fakeBin := filepath.Join(t.TempDir(), "aether")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(fakeBin)
	t.Cleanup(func() { warp.SetBinary("") })

	lastWarpOnly.Store(false)
	warpChosen.Store(false)
	warpActive.Store(true)
	warpOnlySession.Store(true)

	n := config.Network{WarpOnly: true, WarpEnabled: true}
	if err := configureAPIRelay(n); err != nil {
		t.Fatalf("configureAPIRelay: %v", err)
	}
	if !warpActive.Load() {
		t.Fatal("expected warpActive preserved when entering warpOnly during active warpOnlySession")
	}
}
