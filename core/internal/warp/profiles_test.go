package warp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestNetworkProfilesCRUD(t *testing.T) {
	dir := t.TempDir()
	key := "cell:43211"
	if _, ok := loadProfile(dir, key); ok {
		t.Fatal("expected no profile initially")
	}
	want := NetworkProfile{
		Transport: "h3",
		Endpoint:  "162.159.198.1:1701",
		SNI:       "chatgpt.com",
		Opener:    "stun",
	}
	saveProfile(dir, key, want)
	got, ok := loadProfile(dir, key)
	if !ok {
		t.Fatal("expected saved profile")
	}
	if got.Transport != want.Transport || got.Endpoint != want.Endpoint || got.SNI != want.SNI || got.Opener != want.Opener {
		t.Fatalf("got %+v want %+v", got, want)
	}
	// Separate network key is isolated.
	if _, ok := loadProfile(dir, "wifi:192.168.1.1"); ok {
		t.Fatal("unexpected profile for another network")
	}
	deleteProfile(dir, key)
	if _, ok := loadProfile(dir, key); ok {
		t.Fatal("expected profile to be deleted")
	}

	// Single transient failure keeps the profile; second deletes it; success resets FailCount.
	saveProfile(dir, key, want)
	if deleted, fails := recordProfileFailure(dir, key); deleted || fails != 1 {
		t.Fatalf("first fail: deleted=%v fails=%d", deleted, fails)
	}
	if _, ok := loadProfile(dir, key); !ok {
		t.Fatal("expected profile kept after 1 transient failure")
	}
	saveProfile(dir, key, want)
	if got, ok := loadProfile(dir, key); !ok || got.FailCount != 0 {
		t.Fatalf("expected FailCount reset after save, got %+v ok=%v", got, ok)
	}
	if deleted, fails := recordProfileFailure(dir, key); deleted || fails != 1 {
		t.Fatalf("first fail after reset: deleted=%v fails=%d", deleted, fails)
	}
	if deleted, fails := recordProfileFailure(dir, key); !deleted || fails != 2 {
		t.Fatalf("second fail: deleted=%v fails=%d", deleted, fails)
	}
	if _, ok := loadProfile(dir, key); ok {
		t.Fatal("expected profile deleted after 2 consecutive failures")
	}
}

func TestReadLastConnProfile(t *testing.T) {
	dir := t.TempDir()
	body := `peer = "162.159.198.1:1701"
profile = "firewall"
carrier = "masque-h3"
sni = "chatgpt.com"
opener = "stun"
recent = [
    "162.159.198.1:1701",
]
`
	if err := os.WriteFile(filepath.Join(dir, lastConnFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ep, sni, opener := readLastConnProfile(dir)
	if ep != "162.159.198.1:1701" || sni != "chatgpt.com" || opener != "stun" {
		t.Fatalf("got ep=%q sni=%q opener=%q", ep, sni, opener)
	}
}

func TestIsolatedWorkDirAndSyncIdentity(t *testing.T) {
	base := t.TempDir()
	h3, err := isolatedWorkDir(base, "h3")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := isolatedWorkDir(base, "h2")
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h2 {
		t.Fatal("work dirs must differ")
	}
	// Identity registered inside h3 syncs back to baseDir.
	if err := os.WriteFile(filepath.Join(h3, identityFile), []byte("id=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	syncIdentityBack(base, h3)
	if !HasIdentity(base) {
		t.Fatal("expected identity synced back to base")
	}
	// Subsequent isolated dir receives the identity automatically.
	h2Again, err := isolatedWorkDir(base, "h2")
	if err != nil {
		t.Fatal(err)
	}
	if !HasIdentity(h2Again) {
		t.Fatal("expected identity copied into h2")
	}
	// clearLastConn removes only the isolated lastconn file.
	if err := os.WriteFile(filepath.Join(h3, lastConnFile), []byte("peer = \"1.2.3.4:443\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clearLastConn(h3)
	if _, err := os.Stat(filepath.Join(h3, lastConnFile)); !os.IsNotExist(err) {
		t.Fatal("expected stale lastconn removed")
	}
}

func TestProfileArgsAndEnv(t *testing.T) {
	h3Fast := profileArgs("127.0.0.1:10830", "h3", "chatgpt.com", "stun", "162.159.198.1:1701", "", "v4", "")
	wantH3Fast := []string{"--masque", "--h3", "--bind", "127.0.0.1:10830", "--ip", "v4", "--masque-sni", "chatgpt.com", "--opener", "stun", "--peer", "162.159.198.1:1701", "--quick-reconnect"}
	if !slices.Equal(h3Fast, wantH3Fast) {
		t.Fatalf("h3Fast=%v want=%v", h3Fast, wantH3Fast)
	}
	h3Env := profileEnv("h3", "", "", "chrome", "", Options{})
	if slices.Contains(h3Env, "AETHER_MASQUE_MTU=1280") {
		t.Fatalf("H3 must not force MTU=1280: %v", h3Env)
	}
	if !slices.Contains(h3Env, "AETHER_DISABLE_EXTENSION_PERMUTATION=1") {
		t.Fatalf("missing Chrome fingerprint: %v", h3Env)
	}

	h2Fast := profileArgs("127.0.0.1:10830", "h2", "chatgpt.com", "", "162.159.199.2:4443", "", "v4", "")
	wantH2Fast := []string{"--masque", "--h2", "--bind", "127.0.0.1:10830", "--ip", "v4", "--masque-sni", "chatgpt.com", "--peer", "162.159.199.2:4443", "--quick-reconnect"}
	if !slices.Equal(h2Fast, wantH2Fast) {
		t.Fatalf("h2Fast=%v want=%v", h2Fast, wantH2Fast)
	}
	h2Env := profileEnv("h2", "", "", "chrome", "", Options{})
	if !slices.Contains(h2Env, "AETHER_MASQUE_MTU=1280") {
		t.Fatalf("H2 must set MTU=1280: %v", h2Env)
	}

	h3Scan := profileArgs("127.0.0.1:10830", "h3", "", "stun", "", "balanced", "v4", "")
	wantH3Scan := []string{"--masque", "--h3", "--bind", "127.0.0.1:10830", "--scan", "balanced", "--ip", "v4", "--opener", "stun", "--quick-reconnect"}
	if !slices.Equal(h3Scan, wantH3Scan) {
		t.Fatalf("h3Scan=%v want=%v", h3Scan, wantH3Scan)
	}
	h2Scan := profileArgs("127.0.0.1:10830", "h2", "", "", "", "turbo", "v4", "")
	wantH2Scan := []string{"--masque", "--h2", "--bind", "127.0.0.1:10830", "--scan", "turbo", "--ip", "v4", "--quick-reconnect"}
	if !slices.Equal(h2Scan, wantH2Scan) {
		t.Fatalf("h2Scan=%v want=%v", h2Scan, wantH2Scan)
	}
	h2Frag := profileArgs("127.0.0.1:10830", "h2", "", "", "", "balanced", "v4", "soft")
	wantH2Frag := []string{"--masque", "--h2", "--bind", "127.0.0.1:10830", "--scan", "balanced", "--ip", "v4", "--fragment", "--fragment-size", "100-200", "--fragment-delay", "1-3", "--quick-reconnect"}
	if !slices.Equal(h2Frag, wantH2Frag) {
		t.Fatalf("h2Frag=%v want=%v", h2Frag, wantH2Frag)
	}
	if env := profileEnv("h2", "", "soft", "chrome-120", "", Options{}); !slices.Contains(env, "AETHER_MASQUE_H2_FRAGMENT_SNI=1") || !slices.Contains(env, "AETHER_TLS_GROUPS=X25519:P-256:P-384") {
		t.Fatalf("fragment SNI or chrome-120 env missing: %v", env)
	}
	if env := profileEnv("h3", "", "", "chrome-120", "gfw", Options{}); !slices.Contains(env, "AETHER_NOIZE=gfw") || !slices.Contains(env, "AETHER_TLS_GROUPS=X25519:P-256:P-384") {
		t.Fatalf("h3 gfw noize or chrome-120 env missing: %v", env)
	}
	// Manual MTU overrides default.
	if env := profileEnv("h3", "", "", "", "", Options{MTU: 1360}); !slices.Contains(env, "AETHER_MASQUE_MTU=1360") {
		t.Fatalf("manual MTU lost: %v", env)
	}
}

func TestBlackoutScanPair(t *testing.T) {
	tier0, p0, s0, _ := blackoutScanPair(0, "cellular")
	if tier0 != 0 || p0.transport != "h3" || p0.preferAndroid || s0.transport != "h2" || !s0.preferAndroid || p0.fingerprint != "chrome" {
		t.Fatalf("tier0=%d p=%+v s=%+v", tier0, p0, s0)
	}
	tier1, p1, s1, _ := blackoutScanPair(1, "cellular")
	if tier1 != 1 || p1.opener != "quic-v2" || p1.noize != "gfw" || !p1.preferAndroid || s1.fragment != "soft" || s1.fingerprint != "chrome-120" || !s1.preferAndroid {
		t.Fatalf("tier1=%d p=%+v s=%+v", tier1, p1, s1)
	}
	tier2, p2, s2, _ := blackoutScanPair(2, "wifi")
	if tier2 != 2 || p2.fragment != "fine" || p2.ip != "both" || s2.ip != "both" || s2.noize != "aggressive" || s2.fingerprint != "chrome-120" {
		t.Fatalf("tier2=%d p=%+v s=%+v", tier2, p2, s2)
	}
}

func TestSmartScanPlanAndSNIOrder(t *testing.T) {
	p, s, d := smartScanPlan("cellular")
	if p != "h3" || s != "h2" || d != 5*time.Second {
		t.Fatalf("cellular: %s/%s %s", p, s, d)
	}
	p, s, d = smartScanPlan("wifi")
	if p != "h2" || s != "h3" || d != 4*time.Second {
		t.Fatalf("wifi: %s/%s %s", p, s, d)
	}
	p, s, d = smartScanPlan("")
	if p != "h2" || s != "h3" || d != 4*time.Second {
		t.Fatalf("desktop: %s/%s %s", p, s, d)
	}
	snis := smartScanSNIs(t.TempDir())
	if len(snis) == 0 || snis[0] != "chatgpt.com" {
		t.Fatalf("expected chatgpt.com first in smartScanSNIs, got %v", snis)
	}
	h2SNIs := smartScanSNIsFor(t.TempDir(), true)
	if len(h2SNIs) == 0 || h2SNIs[0] != "android.chat.openai.com" {
		t.Fatalf("expected android.chat.openai.com first for h2/escalation, got %v", h2SNIs)
	}
}

func TestH2ProfileStripsOpener(t *testing.T) {
	dir := t.TempDir()
	key := "wifi:192.168.100.1"
	saveProfile(dir, key, NetworkProfile{
		Transport: "h2",
		Endpoint:  "162.159.198.186:443",
		SNI:       "android.chat.openai.com",
		Opener:    "stun+quic-v2",
	})
	got, ok := loadProfile(dir, key)
	if !ok || got.Opener != "" {
		t.Fatalf("expected h2 opener stripped, got %+v ok=%v", got, ok)
	}
}
