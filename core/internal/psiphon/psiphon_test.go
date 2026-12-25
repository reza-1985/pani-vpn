package psiphon

import (
	"encoding/json"
	"testing"
)

func TestBuildConfigChained(t *testing.T) {
	base := []byte(`{"NetworkID":"TEST","PropagationChannelId":"A","SponsorId":"B"}`)
	out, err := BuildConfig(base, "/data/psiphon", "127.0.0.1:10840", "us", "127.0.0.1:10830")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["EgressRegion"] != "US" {
		t.Fatalf("EgressRegion=%v, want US", got["EgressRegion"])
	}
	if got["UpstreamProxyURL"] != "socks5://127.0.0.1:10830" {
		t.Fatalf("UpstreamProxyURL=%v", got["UpstreamProxyURL"])
	}
	if got["BpbSocksListen"] != "127.0.0.1:10840" {
		t.Fatalf("BpbSocksListen=%v", got["BpbSocksListen"])
	}
	if got["ConnectionWorkerPoolSize"] != float64(8) {
		t.Fatalf("ConnectionWorkerPoolSize=%v", got["ConnectionWorkerPoolSize"])
	}
}

func TestBuildConfigAutoDirect(t *testing.T) {
	base := []byte(`{"NetworkID":"TEST","UpstreamProxyURL":"socks5://old"}`)
	out, err := BuildConfig(base, "/data/psiphon", "127.0.0.1:10840", "auto", "")
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["EgressRegion"] != "" {
		t.Fatalf("EgressRegion=%v, want empty", got["EgressRegion"])
	}
	if _, ok := got["UpstreamProxyURL"]; ok {
		t.Fatalf("UpstreamProxyURL should be removed when direct")
	}
}

func TestHandleLineNotices(t *testing.T) {
	e := &Engine{}
	ready := false
	mark := func() { ready = true }

	e.handleLine(`{"noticeType":"ConnectedServerRegion","data":{"region":"us"}}`, mark)
	if e.ExitRegion() != "US" {
		t.Fatalf("ExitRegion=%q, want US", e.ExitRegion())
	}
	e.handleLine(`{"event":"ready"}`, mark)
	if !ready || !e.Ready() {
		t.Fatalf("expected ready=true")
	}
	e.handleLine(`{"noticeType":"Tunnels","data":{"count":0}}`, mark)
	if e.Ready() {
		t.Fatalf("expected ready=false after tunnel lost")
	}
	e.handleLine(`{"noticeType":"Tunnels","data":{"count":1}}`, mark)
	if !e.Ready() {
		t.Fatalf("expected ready=true after tunnel restored")
	}
}
