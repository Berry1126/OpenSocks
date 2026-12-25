package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCredentialStoreUsesRootOnlyPermissions(t *testing.T) {
	original := credentialsFile
	credentialsFile = filepath.Join(t.TempDir(), "credentials.json")
	t.Cleanup(func() { credentialsFile = original })
	want := &savedCredentials{AuthBy: "email", AuthType: "password", Email: "user@example.com", Password: "secret"}
	if err := saveCredentials(want); err != nil {
		t.Fatal(err)
	}
	got, err := loadCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != want.Email || got.Password != want.Password {
		t.Fatalf("credentials = %#v", got)
	}
	info, err := os.Stat(credentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("permissions = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(credentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte("user@example.com")) {
		t.Fatalf("credential file contains plaintext: %s", raw)
	}
	keyInfo, err := os.Stat(credentialKeyFile())
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("key permissions = %o, want 600", keyInfo.Mode().Perm())
	}
}

func TestCredentialStoreRejectsPlaintext(t *testing.T) {
	original := credentialsFile
	credentialsFile = filepath.Join(t.TempDir(), "credentials.enc")
	t.Cleanup(func() { credentialsFile = original })
	if err := os.WriteFile(credentialsFile, []byte(`{"email":"user@example.com","password":"secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredentials(); err == nil {
		t.Fatal("plaintext credential store was accepted")
	}
}

func TestConnectionHistoryStoresServerAndRegion(t *testing.T) {
	original := historyFile
	historyFile = filepath.Join(t.TempDir(), "history.json")
	t.Cleanup(func() { historyFile = original })
	ln := &line{ID: 12, Name: "test-line", Location: "Shanghai", Category: "normal"}
	resp := ssConfig()
	resp.LineID, resp.LineName = ln.ID, ln.Name
	if err := appendHistory(ln, resp); err != nil {
		t.Fatal(err)
	}
	records, err := loadHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("history length = %d", len(records))
	}
	got := records[0]
	if got.LineID != 12 || got.Location != "Shanghai" || got.Server != "5.6.7.8" || got.Port != 443 {
		t.Fatalf("history entry = %#v", got)
	}
}

func TestParsePingLatency(t *testing.T) {
	for _, test := range []struct {
		output string
		want   float64
	}{
		{"64 bytes: time=12.34 ms", 12.34},
		{"64 bytes: time<1 ms", 1},
	} {
		got, err := parsePingLatency(test.output)
		if err != nil || got != test.want {
			t.Fatalf("parsePingLatency(%q) = %v, %v", test.output, got, err)
		}
	}
}

func TestActiveVIP(t *testing.T) {
	if !activeVIP(&account{Expired: false, RemainingDays: 1}) {
		t.Fatal("active subscription was not recognized")
	}
	if activeVIP(&account{Expired: true, RemainingDays: 10}) {
		t.Fatal("expired subscription was recognized as active")
	}
	if activeVIP(nil) {
		t.Fatal("nil account was recognized as active")
	}
}

func TestHonorOfKingsDomainsIncludeSubdomains(t *testing.T) {
	for _, name := range []string{
		"pvp.qq.com",
		"update.pvp.qq.com",
		"cdn.game.gtimg.cn",
		"receiver.msdk.qq.com",
	} {
		if got := serviceForDNSNames([]string{name}); got != "honor_of_kings" {
			t.Fatalf("serviceForDNSNames(%q) = %q, want honor_of_kings", name, got)
		}
	}
}

func TestBilibiliCDNDomainsIncludeAllSubdomains(t *testing.T) {
	for _, name := range []string{
		"api.biliapi.net",
		"upos-sz-mirrorcos.bilivideo.com",
		"i0.hdslb.com",
		"static.bilicdn2.com",
	} {
		if got := serviceForDNSNames([]string{name}); got != "bilibili" {
			t.Fatalf("serviceForDNSNames(%q) = %q, want bilibili", name, got)
		}
	}
}

func TestDNSResponseKeepsEveryMatchingService(t *testing.T) {
	got := serviceGroupsForDNSNames([]string{"video.bilibili.com", "shared.alicdn.com"})
	want := map[string]bool{"bilibili": true, "alipay_alibaba": true}
	for _, group := range got {
		delete(want, group)
	}
	if len(want) != 0 {
		t.Fatalf("serviceGroupsForDNSNames() = %v, missing %v", got, want)
	}
}

func TestChinaRouteDNSNamesIncludeAllCNDomainsAndKnownServices(t *testing.T) {
	for _, name := range []string{"www.12306.cn", "quote.eastmoney.com", "cdn.game.gtimg.cn"} {
		if !chinaRouteForDNSNames([]string{name}) {
			t.Fatalf("China DNS name %q was not routed", name)
		}
	}
	for _, name := range []string{"www.google.com", "cloudflare-test.example.cn"} {
		if chinaRouteForDNSNames([]string{name}) {
			t.Fatalf("unlisted/non-China DNS name %q was blindly routed", name)
		}
	}
}

func TestHonorOfKingsDirectBattleServers(t *testing.T) {
	for _, address := range []string{"43.129.255.150", "43.129.111.193", "43.154.252.89"} {
		ip := net.ParseIP(address)
		matched := false
		for _, raw := range honorOfKingsDirectCIDRs {
			_, network, err := net.ParseCIDR(raw)
			if err != nil {
				t.Fatalf("invalid Honor of Kings CIDR %q: %v", raw, err)
			}
			if network.Contains(ip) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("direct battle server %s is not classified", address)
		}
	}
}

func TestApplyTrafficSampleGuardsZeroDeltaTimeAndTracksDeltas(t *testing.T) {
	trafficState.Lock()
	origData := trafficState.Data
	origUp, origDown := trafficState.UpRate, trafficState.DownRate
	trafficState.Data = persistedTraffic{Services: map[string]*serviceTraffic{}}
	trafficState.UpRate, trafficState.DownRate = 100, 200
	trafficState.Unlock()
	t.Cleanup(func() {
		trafficState.Lock()
		trafficState.Data = origData
		trafficState.UpRate, trafficState.DownRate = origUp, origDown
		trafficState.Unlock()
	})

	prev := map[string]uint64{"proxy_up": 100, "proxy_down": 200}
	curr := map[string]uint64{"proxy_up": 150, "proxy_down": 300}
	applyTrafficSample(curr, prev, 0)

	trafficState.Lock()
	defer trafficState.Unlock()
	if math.IsNaN(trafficState.UpRate) || math.IsInf(trafficState.UpRate, 0) || math.IsNaN(trafficState.DownRate) || math.IsInf(trafficState.DownRate, 0) {
		t.Fatalf("invalid rate after dt=0: up=%v down=%v", trafficState.UpRate, trafficState.DownRate)
	}
	if trafficState.Data.Up != 50 || trafficState.Data.Down != 100 {
		t.Fatalf("unexpected totals: up=%d down=%d", trafficState.Data.Up, trafficState.Data.Down)
	}
}

func TestDNSRouteExcludesSubdomains(t *testing.T) {
	excluded := []string{"bilibili.com"}
	if chinaRouteForDNSNamesWithExcludes([]string{"api.bilibili.com"}, excluded) {
		t.Fatal("excluded subdomain was routed")
	}
	if groups := serviceGroupsForDNSNamesWithExcludes([]string{"api.bilibili.com"}, excluded); len(groups) != 0 {
		t.Fatalf("excluded subdomain matched service groups: %v", groups)
	}
	if !chinaRouteForDNSNamesWithExcludes([]string{"www.qq.com"}, excluded) {
		t.Fatal("non-excluded China domain was dropped")
	}
}

func TestTrafficResponseIsSnapshot(t *testing.T) {
	old := trafficState.Data
	defer func() { trafficState.Data = old }()
	trafficState.Data = persistedTraffic{Services: map[string]*serviceTraffic{"test": {Up: 17}}}
	response := trafficStats()
	trafficState.Data.Services["test"].Up = 42
	trafficState.Data.Services["added"] = &serviceTraffic{}
	raw, err := json.Marshal(response["services"])
	if err != nil || !bytes.Contains(raw, []byte("\"up_bytes\":17")) || bytes.Contains(raw, []byte("added")) {
		t.Fatalf("traffic response changed after sampling: %s (%v)", raw, err)
	}
}

func TestDynamicRoutesFollowTableLifetime(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // isolate nft and ip
	redirectMu.Lock()
	defer redirectMu.Unlock()
	old := dynamicElements
	defer func() { dynamicElements = old }()
	dynamicElements = make(map[string]time.Time)
	const ip = "192.0.2.3"
	sets := map[string][]string{"domain4": {ip, ip}}
	rememberDynamicElements("domain4", []string{ip})
	now := dynamicElements["domain4\x00"+ip]
	if len(pendingDynamicElements(sets, now)) != 0 {
		t.Fatal("already installed route submitted again")
	}
	if got := pendingDynamicElements(sets, now.Add(dynamicRouteTTL)); len(got["domain4"]) != 1 {
		t.Fatalf("expired route should be reinstalled exactly once: %v", got)
	}
	rememberDynamicElements("domain4", []string{ip})
	teardownRedirectLocked()
	if dynamicElements != nil {
		t.Fatal("deleted table still suppresses DNS updates")
	}
}

func TestLatencyCacheKeyIncludesPort(t *testing.T) {
	if latencyCacheKey("1.2.3.4", 443) == latencyCacheKey("1.2.3.4", 8443) {
		t.Fatal("latency cache key collided across different ports")
	}
}

func TestSpeedServerEndpointResolvesRelativePaths(t *testing.T) {
	got := speedServerEndpoint("http://speed.example.com:8080/speedtest/upload.php", "latency.txt")
	if got != "http://speed.example.com:8080/speedtest/latency.txt" {
		t.Fatalf("endpoint = %q", got)
	}
	gotAlt := speedServerEndpoint("https://speed.example.com/custom/endpoint", "random4000x4000.jpg")
	if gotAlt != "https://speed.example.com/custom/random4000x4000.jpg" {
		t.Fatalf("endpoint = %q", gotAlt)
	}
}

func TestMobileRoutesExcludePairingAndSetup(t *testing.T) {
	s := newServer(newController(&settings{}))
	localMux := s.routes(true)
	mobileMux := s.routes(false)

	req := httptest.NewRequest(http.MethodGet, "/mobile/pairing", nil)
	recMobile := httptest.NewRecorder()
	mobileMux.ServeHTTP(recMobile, req)
	if recMobile.Code != http.StatusNotFound {
		t.Fatalf("mobile /mobile/pairing status = %d, want 404", recMobile.Code)
	}

	reqSetup := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(`{"mode":"smart"}`))
	recSetup := httptest.NewRecorder()
	mobileMux.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusNotFound {
		t.Fatalf("mobile /setup status = %d, want 404", recSetup.Code)
	}

	recLocal := httptest.NewRecorder()
	localMux.ServeHTTP(recLocal, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	if recLocal.Code != http.StatusOK {
		t.Fatalf("local /traffic status = %d, want 200", recLocal.Code)
	}
}

func TestPartialSettingsDecodePreservesOmittedStringFields(t *testing.T) {
	var in struct {
		Region         *string `json:"region"`
		ExcludeDomains *string `json:"exclude_domains"`
	}
	if err := json.Unmarshal([]byte(`{"region":"Shanghai"}`), &in); err != nil {
		t.Fatal(err)
	}
	if in.Region == nil || *in.Region != "Shanghai" {
		t.Fatalf("region = %v, want Shanghai", in.Region)
	}
	if in.ExcludeDomains != nil {
		t.Fatalf("omitted exclude_domains = %q, want nil", *in.ExcludeDomains)
	}
}

func TestDNSLookupPreservesGroupPriorityAndCN(t *testing.T) {
	groups := serviceGroupsForDNSNames([]string{"cdn.alicdn.com", "live.pvp.qq.com"})
	want := []string{"honor_of_kings", "qq_wechat", "alipay_alibaba", "games"}
	if len(groups) != len(want) {
		t.Fatalf("groups = %v, want %v", groups, want)
	}
	for i := range want {
		if groups[i] != want[i] {
			t.Fatalf("groups[%d] = %q, want %q (full=%v)", i, groups[i], want[i], groups)
		}
	}
	if !chinaRouteForDNSNames([]string{"sub.12306.cn"}) {
		t.Fatal("expected listed .cn subdomain to match China route")
	}
	if chinaRouteForDNSNames([]string{"sub.unlisted-cloudflare.cn"}) {
		t.Fatal("unlisted .cn subdomain must not blindly match China route")
	}
	if !chinaRouteForDNSNames([]string{"xn--f91ab.com"}) {
		t.Fatal("expected Punycode cnDomainSuffixes entry to match")
	}
}

func TestZeroReaderFillsLargeBuffersWithZeros(t *testing.T) {
	buf := make([]byte, (128<<10)+17)
	for i := range buf {
		buf[i] = 0xaa
	}
	n, err := (zeroReader{}).Read(buf)
	if err != nil || n != len(buf) {
		t.Fatalf("Read = (%d, %v), want (%d, nil)", n, err, len(buf))
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("non-zero byte at %d: %#x", i, b)
		}
	}
}

func TestParseDomainListFormats(t *testing.T) {
	raw := []byte(`
# comment line
server=/bilibili.com/114.114.114.114
local=/qq.com/223.5.5.5
domain:iqiyi.com
full:api.youku.com
DOMAIN-SUFFIX,weibo.com,PROXY
DOMAIN,www.jd.com,PROXY
taobao.com # inline comment
taobao.com
invalid domain with spaces
蚂蚁.com
`)
	got := parseDomainList(raw)
	for _, want := range []string{"bilibili.com", "qq.com", "iqiyi.com", "api.youku.com", "weibo.com", "www.jd.com", "taobao.com"} {
		if !containsHash(got, fnv1a64(want)) {
			t.Fatalf("missing parsed domain hash for %q", want)
		}
	}
	if len(got) != 7 {
		t.Fatalf("parsed deduplicated hash count = %d, want 7", len(got))
	}
}

func TestRulesFileOverrideAndExternalDomains(t *testing.T) {
	t.Cleanup(func() {
		rulesMu.Lock()
		rulesFileCache.loaded = false
		externalDomainsCache.url = ""
		externalDomainsCache.hashes = nil
		applyRoutingRulesLocked(defaultRules, nil)
		rulesMu.Unlock()
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("server=/customcn.example.org/114.114.114.114\n"))
	}))
	defer srv.Close()

	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	customRules := `{
  "service_groups": [
    {"name": "custom_svc", "domains": ["svc.example.net"]}
  ]
}`
	if err := os.WriteFile(rulesPath, []byte(customRules), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := &settings{
		RulesFile:       rulesPath,
		ChinaDomainsURL: srv.URL + "/accelerated-domains.china.conf",
		IncludeDomains:  "one.example\ntwo.example",
	}
	refreshExternalRules(cfg, refreshLocalRules(cfg))

	if !chinaRouteForDNSNames([]string{"sub.customcn.example.org"}) {
		t.Fatal("expected external China domain to match")
	}
	groups := serviceGroupsForDNSNames([]string{"edge.svc.example.net"})
	if len(groups) != 1 || groups[0] != "custom_svc" {
		t.Fatalf("groups = %v, want [custom_svc]", groups)
	}
	if !chinaRouteForDNSNames([]string{"cdn.two.example"}) || chinaRouteForDNSNamesWithExcludes([]string{"cdn.two.example"}, []string{"cdn.two.example"}) {
		t.Fatal("user domain rules did not apply to observed DNS replies")
	}
	cfg.ChinaDomainsSHA256 = strings.Repeat("0", 64)
	refreshExternalRules(cfg, refreshLocalRules(cfg))
	if chinaRouteForDNSNames([]string{"sub.customcn.example.org"}) {
		t.Fatal("reused external domains from a different checksum")
	}
	older := &settings{ChinaDomainsURL: srv.URL + "/old"}
	generation := refreshLocalRules(older)
	refreshLocalRules(&settings{IncludeDomains: "new.example"})
	refreshExternalRules(older, generation)
	if !chinaRouteForDNSNames([]string{"new.example"}) || chinaRouteForDNSNames([]string{"sub.customcn.example.org"}) {
		t.Fatal("late download overwrote the newer rules")
	}
}

func TestManagedProcDetectsExitImmediately(t *testing.T) {
	cmd := exec.Command("go", "version")
	proc, err := startManagedProc(cmd)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-proc.done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for managedProc exit")
	}
	if proc.isAlive() {
		t.Fatal("expected exited managedProc to report isAlive() == false")
	}
	stopManagedProc(proc, time.Second)
}

func TestControllerManualDisconnectPreventsAutoReconnectState(t *testing.T) {
	ctl := newController(&settings{})
	ctl.teardownUnhealthy("upstream unreachable")
	if ctl.isManualDisconnect() {
		t.Fatal("teardownUnhealthy must not set manualDisconnect")
	}
	if ctl.healthError() != "upstream unreachable" {
		t.Fatalf("healthError = %q, want upstream unreachable", ctl.healthError())
	}

	ctl.setManualDisconnect(true)
	if !ctl.isManualDisconnect() {
		t.Fatal("expected manualDisconnect == true")
	}
	ctl.setHealthError("")
	if ctl.healthError() != "" {
		t.Fatalf("expected cleared healthError, got %q", ctl.healthError())
	}
}

func startMockShadowsocksCFBServer(t *testing.T, method, password string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		key := evpBytesToKey(password, cfbsKeySize(method))
		block, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				clientIV := make([]byte, aes.BlockSize)
				if _, err := io.ReadFull(c, clientIV); err != nil {
					return
				}
				dec := cipher.NewCFBDecrypter(block, clientIV)
				buf := make([]byte, 256)
				var plain bytes.Buffer
				for !bytes.Contains(plain.Bytes(), []byte("\r\n\r\n")) {
					n, err := c.Read(buf)
					if n > 0 {
						chunk := make([]byte, n)
						dec.XORKeyStream(chunk, buf[:n])
						plain.Write(chunk)
					}
					if err != nil {
						return
					}
				}
				if plain.Bytes()[0] != 0x03 {
					return
				}
				serverIV := make([]byte, aes.BlockSize)
				if _, err := io.ReadFull(rand.Reader, serverIV); err != nil {
					return
				}
				resp := []byte("HTTP/1.1 204 No Content\r\n\r\n")
				out := make([]byte, aes.BlockSize+len(resp))
				copy(out, serverIV)
				cipher.NewCFBEncrypter(block, serverIV).XORKeyStream(out[aes.BlockSize:], resp)
				_, _ = c.Write(out)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestEVPMD5KeyDerivation(t *testing.T) {
	if got := cfbsKeySize("AES-256-CFB"); got != 32 {
		t.Fatalf("cfbsKeySize(AES-256-CFB) = %d, want 32", got)
	}
	if got := cfbsKeySize("chacha20-ietf-poly1305"); got != 0 {
		t.Fatalf("cfbsKeySize(chacha20) = %d, want 0", got)
	}
	key16 := evpBytesToKey("foobar", 16)
	if hex.EncodeToString(key16) != "3858f62230ac3c915f300c664312c63f" {
		t.Fatalf("evpBytesToKey(foobar, 16) = %x", key16)
	}
	key32 := evpBytesToKey("foobar", 32)
	if len(key32) != 32 || !bytes.Equal(key32[:16], key16) {
		t.Fatalf("evpBytesToKey(foobar, 32) invalid: %x", key32)
	}
}

func TestProbeShadowsocksEndpointSucceedsOnValidCFBReply(t *testing.T) {
	addr, stop := startMockShadowsocksCFBServer(t, "aes-256-cfb", "test-pass")
	defer stop()

	if err := probeShadowsocksEndpoint(proxySlotConfig{
		Endpoint: addr,
		Method:   "aes-256-cfb",
		Password: "test-pass",
	}, 2*time.Second); err != nil {
		t.Fatalf("probeShadowsocksEndpoint failed on valid CFB server: %v", err)
	}

	if err := probeShadowsocksEndpoint(proxySlotConfig{
		Endpoint: addr,
		Method:   "aes-256-cfb",
		Password: "wrong-pass",
	}, 2*time.Second); err == nil {
		t.Fatal("expected probeShadowsocksEndpoint error with wrong password")
	}
}

func TestProbeShadowsocksEndpointDetectsReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()

	err = probeShadowsocksEndpoint(proxySlotConfig{
		Endpoint: ln.Addr().String(),
		Method:   "aes-256-cfb",
		Password: "test-pass",
	}, 2*time.Second)
	if err == nil {
		t.Fatal("expected probeShadowsocksEndpoint error when server resets connection after TCP handshake")
	}
}

func TestProbeConnectionHealthDetectsUnreachableEndpoint(t *testing.T) {
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	localPort := localLn.Addr().(*net.TCPAddr).Port

	upstreamAddr, stopUpstream := startMockShadowsocksCFBServer(t, "aes-256-cfb", "slot-pass")
	defer stopUpstream()
	slot1 := proxySlotConfig{Endpoint: upstreamAddr, Method: "aes-256-cfb", Password: "slot-pass"}

	proc := &managedProc{done: make(chan struct{})}
	defer close(proc.done)

	ctl := newController(&settings{})
	ctl.engine.mu.Lock()
	ctl.engine.procs = []*managedProc{proc}
	ctl.engine.ports = []int{localPort}
	ctl.engine.endpoints = []string{upstreamAddr}
	ctl.engine.slotConfigs = []proxySlotConfig{slot1}
	ctl.engine.connected = true
	ctl.engine.mu.Unlock()

	if err := ctl.probeConnectionHealth(); err != nil {
		t.Fatalf("probeConnectionHealth failed with reachable local+upstream: %v", err)
	}

	// Dual-session strict health check: 1 reachable + 1 dead slot must fail.
	ctl.engine.mu.Lock()
	ctl.engine.endpoints = []string{upstreamAddr, "127.0.0.1:1"}
	ctl.engine.slotConfigs = []proxySlotConfig{slot1, {Endpoint: "127.0.0.1:1", Method: "aes-256-cfb", Password: "slot-pass"}}
	ctl.engine.mu.Unlock()
	if err := ctl.probeConnectionHealth(); err == nil {
		t.Fatal("expected probeConnectionHealth error when one slot in multi-session is dead")
	}

	stopUpstream()
	ctl.engine.mu.Lock()
	ctl.engine.endpoints = []string{upstreamAddr}
	ctl.engine.slotConfigs = []proxySlotConfig{slot1}
	ctl.engine.mu.Unlock()
	if err := ctl.probeConnectionHealth(); err == nil {
		t.Fatal("expected probeConnectionHealth error when upstream endpoint is closed")
	}
}
