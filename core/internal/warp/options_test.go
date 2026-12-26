package warp

import (
	"slices"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// The settings made by hand narrow the ways and reach the engine's
// environment after the way's own, so they win.
func TestOptions(t *testing.T) {
	ways := []evasion.Tunnel{{Name: "sni", Env: []string{"AETHER_MASQUE_SNI=chatgpt.com"}}, {Name: "plain"}, {Name: "fragment"}}
	names := func(ws []evasion.Tunnel) []string {
		var out []string
		for _, w := range ws {
			out = append(out, w.Name)
		}
		return out
	}
	if got := names(Options{}.apply(ways)); !slices.Equal(got, []string{"sni", "plain", "fragment"}) {
		t.Errorf("automatic: %v", got)
	}
	if got := names(Options{Way: "fragment"}.apply(ways)); !slices.Equal(got, []string{"fragment"}) {
		t.Errorf("one way: %v", got)
	}
	if got := names(Options{Way: "gone"}.apply(ways)); len(got) != 3 {
		t.Errorf("a way this build lacks: %v", got)
	}
	if got := names(Options{SNI: "example.com"}.apply(ways)); !slices.Equal(got, []string{"sni", "fragment"}) {
		t.Errorf("own name, plain dropped: %v", got)
	}
	if got := names(Options{SNI: "example.com"}.apply(ways[1:2])); !slices.Equal(got, []string{"plain"}) {
		t.Errorf("own name, plain the only way: %v", got)
	}

	o := Options{SNI: "example.com", IP: "v6", Endpoint: "162.159.198.1:443", Way: "sni", Scan: "thorough", MTU: 1280}
	if got := o.env(); !slices.Equal(got, []string{"AETHER_MASQUE_SNI=example.com", "AETHER_IP=v6", "AETHER_PEER=162.159.198.1:443", "AETHER_SCAN=thorough", "AETHER_MASQUE_MTU=1280"}) {
		t.Errorf("env %v", got)
	}
	if got := o.String(); got != "sni=example.com ip=v6 endpoint=162.159.198.1:443 way=sni scan=thorough mtu=1280" {
		t.Errorf("String %q", got)
	}

	fp := Options{Fingerprint: "chrome"}.env()
	if len(fp) != len(Fingerprints["chrome"]) || !slices.Contains(fp, "AETHER_TLS_ALPS=new") || !slices.Contains(fp, "AETHER_DISABLE_EXTENSION_PERMUTATION=1") {
		t.Errorf("fingerprint env %v", fp)
	}
	for _, kv := range fp {
		if kv == "AETHER_TLS_SERVER_PADDING=6000" {
			t.Errorf("chrome fingerprint still sends stale server padding: %v", fp)
		}
	}
	if got := (Options{Fingerprint: "chrome"}).String(); got != "fingerprint=chrome" {
		t.Errorf("String %q", got)
	}
	fp120 := Options{Fingerprint: "chrome-120"}.env()
	if len(fp120) != len(Fingerprints["chrome-120"]) || !slices.Contains(fp120, "AETHER_TLS_GROUPS=X25519:P-256:P-384") || !slices.Contains(fp120, "AETHER_DISABLE_EXTENSION_PERMUTATION=1") {
		t.Errorf("chrome-120 env %v", fp120)
	}

	// Explicit transport filters incompatible ways and overrides way flags.
	fullWays := []evasion.Tunnel{
		{Name: "h3-stun", Args: []string{"--h3", "--opener", "stun"}},
		{Name: "sni"},
		{Name: "plain"},
		{Name: "fragment", Args: []string{"--fragment"}},
	}
	if got := names(Options{Transport: "h2"}.apply(fullWays)); !slices.Equal(got, []string{"sni", "plain", "fragment"}) {
		t.Errorf("h2 ways: %v", got)
	}
	if got := names(Options{Transport: "h3"}.apply(fullWays)); !slices.Equal(got, []string{"h3-stun", "sni", "plain"}) {
		t.Errorf("h3 ways: %v", got)
	}
	if got := (Options{Transport: "h2"}).buildArgs("127.0.0.1:10830", fullWays[0]); !slices.Equal(got, []string{"--masque", "--h2", "--bind", "127.0.0.1:10830"}) {
		t.Errorf("h2 buildArgs stripped h3/opener: %v", got)
	}
	if got := (Options{Transport: "h3", Opener: "quic-v2"}).buildArgs("127.0.0.1:10830", fullWays[0]); !slices.Equal(got, []string{"--masque", "--h3", "--bind", "127.0.0.1:10830", "--opener", "quic-v2"}) {
		t.Errorf("h3 buildArgs custom opener: %v", got)
	}
	if got := (Options{Transport: "h3"}).buildArgs("127.0.0.1:10830", fullWays[1]); !slices.Equal(got, []string{"--masque", "--h3", "--bind", "127.0.0.1:10830", "--opener", "stun"}) {
		t.Errorf("h3 buildArgs default opener: %v", got)
	}
	if got := (Options{}).buildArgs("127.0.0.1:10830", fullWays[0]); !slices.Equal(got, []string{"--masque", "--bind", "127.0.0.1:10830", "--h3", "--opener", "stun"}) {
		t.Errorf("auto buildArgs on h3-stun: %v", got)
	}

	// The noise is HTTP/3's: with HTTP/2 the engine has none to make.
	if got := (Options{Noize: "gfw"}).env(); len(got) != 0 {
		t.Errorf("noise over HTTP/2: %v", got)
	}
	if o := (Options{Transport: "h3", Opener: "stun", Noize: "gfw"}); !slices.Equal(o.env(), []string{"AETHER_NOIZE=gfw"}) || o.transportArg() != "--h3" || o.String() != "transport=h3 opener=stun noize=gfw" {
		t.Errorf("HTTP/3: %v %s %q", o.env(), o.transportArg(), o.String())
	}
	if (Options{}).transportArg() != "--h2" {
		t.Error("HTTP/2 by default")
	}

	var e Engine
	if e.SetOptions(Options{}) {
		t.Error("no settings reported as a change")
	}
	if !e.SetOptions(o) || e.SetOptions(o) || e.options() != o {
		t.Error("SetOptions")
	}
}
