package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// mihomo (Clash Meta) engine supervision.
// Config is generated from the resolved server config and written as JSON
// (mihomo accepts both JSON and YAML), then the engine is started with the
// runtime config dir /tmp/opensocks (override with OPENSOCKS_DIR for testing).

var (
	// Runtime assets are intentionally kept in tmpfs. Typical OpenWrt targets
	// have too little writable flash for mihomo plus the GeoIP database.
	engineDir    = envOr("OPENSOCKS_DIR", "/tmp/opensocks")
	engineConf   = func() string { return engineDir + "/config.yaml" }()
	geoipFile    = func() string { return engineDir + "/country.mmdb" }()
	engineBinary = "/usr/bin/mihomo"
	engineAPI    = "127.0.0.1:9090"
	mixedPort    = 7890
	dualPort     = 7892
	triplePort   = 7894
	socksPort    = 7891
	dnsPort      = 1053
)

type managedProc struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func startManagedProc(cmd *exec.Cmd) (*managedProc, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &managedProc{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *managedProc) isAlive() bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func stopManagedProc(p *managedProc, timeout time.Duration) {
	if p == nil || !p.isAlive() {
		return
	}
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-p.done:
	case <-time.After(timeout):
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.done
	}
}

type proxySlotConfig struct {
	Endpoint string
	Method   string
	Password string
}

type engine struct {
	mu           sync.Mutex
	procs        []*managedProc
	ports        []int
	endpoints    []string
	slotConfigs  []proxySlotConfig
	connected    bool
	lineName     string
	lineID       int
	server       string
	servers      []string
	sessionLines []sessionLineStatus
}

type sessionLineStatus struct {
	Slot     int    `json:"slot"`
	LineID   int    `json:"lineID"`
	LineName string `json:"lineName"`
}

func newEngine() *engine {
	return &engine{}
}

// cleanupStaleEngine removes only ss-redir processes created from our config.
// This is needed when the kernel killed the Go parent before it could reap its
// child; otherwise a later start can fail with "address already in use".
func cleanupStaleEngine() {
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
		if err != nil {
			continue
		}
		text := strings.ReplaceAll(string(cmdline), "\x00", " ")
		if strings.Contains(text, "ss-redir") && strings.Contains(text, engineDir+"/config") {
			_ = terminatePID(pid)
		}
	}
}

// generateConfig renders the mihomo config (JSON) for the resolved server.
func generateConfig(conn *connectResponse, mode string, tun bool) ([]byte, error) {
	proxies := buildProxies(conn)
	if len(proxies) == 0 {
		return nil, fmt.Errorf("no usable proxy config from server")
	}
	proxyNames := make([]string, 0, len(proxies))
	for _, p := range proxies {
		if n, ok := p["name"].(string); ok {
			proxyNames = append(proxyNames, n)
		}
	}

	cfg := map[string]any{
		"mode":                "rule",
		"port":                mixedPort,
		"socks-port":          socksPort,
		"allow-lan":           true, // LAN clients reach the proxy through the router
		"external-controller": engineAPI,
		"log-level":           "info",
		"dns": map[string]any{
			"enable":             true,
			"ipv6":               false,
			"listen":             "0.0.0.0:" + fmt.Sprint(dnsPort),
			"enhanced-mode":      "fake-ip",
			"fake-ip-range":      "28.0.0.0/8",
			"nameserver":         []string{"223.5.5.5", "119.29.29.29", "8.8.4.4", "1.0.0.1"},
			"default-nameserver": []string{"223.5.5.5", "119.29.29.29", "8.8.4.4", "1.0.0.1"},
			"fallback-filter":    map[string]any{"geoip": false, "geoip-code": ""},
			"fake-ip-filter":     []string{"+.stun.*.*", "*.msftncsi.com", "*.mcdn.bilivideo.cn", "WORKGROUP"},
		},
		"proxies":      proxies,
		"proxy-groups": buildGroups(proxyNames),
		"rules":        buildRules(mode),
	}

	if tun {
		cfg["tun"] = map[string]any{
			"enable":                true,
			"stack":                 "system",
			"auto-route":            true,
			"auto-redirect":         true,
			"dns-hijack":            []string{"any:53"},
			"auto-detect-interface": true,
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// buildProxies converts the resolved server config into clash proxy entries.
func buildProxies(conn *connectResponse) []map[string]any {
	var out []map[string]any
	add := func(c *connectConfig) {
		if c == nil {
			return
		}
		// prefer the line's declared protocol, fall back to any available
		for _, b := range orderedBoots(c) {
			if b == nil || b.Server == "" || b.Port <= 0 {
				continue
			}
			if b.Proto == "Trojan" {
				if p := trojanProxy(b); p != nil {
					out = append(out, p)
				}
			} else {
				if p := ssProxy(b); p != nil {
					out = append(out, p)
				}
			}
			return
		}
	}
	add(conn.Config)
	for _, c := range conn.Configs {
		add(c)
	}
	return out
}

// orderedBoots orders the protocol variants so the line's declared protocol
// (Config.proto) is tried first: 0=SS, 1=GTS, 3=SSW, 5=Trojan.
func orderedBoots(c *connectConfig) []*bootsInfo {
	first := map[int]*bootsInfo{0: c.SSConf, 1: c.GTSConf, 3: c.SSWConf, 5: c.TrojanConf}[c.Proto]
	rest := []*bootsInfo{c.SSConf, c.SSWConf, c.GTSConf, c.TrojanConf}
	out := make([]*bootsInfo, 0, len(rest))
	if first != nil {
		out = append(out, first)
	}
	for _, b := range rest {
		if b != nil && b != first {
			out = append(out, b)
		}
	}
	return out
}

func ssProxy(b *bootsInfo) map[string]any {
	return map[string]any{
		"type":     "ss",
		"name":     b.Server + ":" + fmt.Sprint(b.Port),
		"server":   b.Server,
		"port":     b.Port,
		"cipher":   defaultStr(b.Method, "chacha20-ietf-poly1305"),
		"password": b.Password,
		"udp":      true,
	}
}

func trojanProxy(b *bootsInfo) map[string]any {
	p := map[string]any{
		"type":     "trojan",
		"name":     b.Server + ":" + fmt.Sprint(b.Port),
		"server":   b.Server,
		"port":     b.Port,
		"password": b.Password,
		"udp":      true,
	}
	if b.Websocket != nil && b.Websocket.Enabled {
		ws := map[string]any{"path": b.Websocket.Path}
		if b.Websocket.Host != "" {
			ws["headers"] = map[string]any{"Host": b.Websocket.Host}
		}
		p["network"] = "ws"
		p["ws-opts"] = ws
	}
	if b.Ssl != nil {
		if b.Ssl.SNI != "" {
			p["sni"] = b.Ssl.SNI
		}
		if b.Ssl.Verify != nil && !*b.Ssl.Verify {
			p["skip-cert-verify"] = true
		}
	}
	return p
}

func buildGroups(proxyNames []string) []map[string]any {
	return []map[string]any{{
		"name":      "PROXY",
		"type":      "url-test",
		"url":       "https://connect.rom.miui.com/generate_204",
		"interval":  300,
		"tolerance": 120,
		"proxies":   proxyNames,
	}}
}

func buildRules(mode string) []string {
	var rules []string
	if mode != "global" {
		// smart / default routing: only Chinese sites & IPs go through the
		// proxy; everything else (Twitter, YouTube, ...) flows via the WAN
		// directly (MATCH,DIRECT).
		for _, d := range currentChinaDomains() {
			rules = append(rules, "DOMAIN-SUFFIX,"+d+",PROXY")
		}
		rules = append(rules, "GEOIP,CN,PROXY")
	}
	if mode == "global" {
		rules = append(rules, "MATCH,PROXY")
	} else {
		rules = append(rules, "MATCH,DIRECT")
	}
	return rules
}

// cnDomainSuffixes is initialized from default_rules.json (and updated by rules.go).
var cnDomainSuffixes []string

func defaultStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ensureGeoIP downloads the GeoIP database if missing (needed by GEOIP rules).
func ensureGeoIP(url string) error {
	if fileExists(geoipFile) {
		return nil
	}
	if url == "" {
		return fmt.Errorf("geoip db missing and geoip_url is empty")
	}
	if err := download(url, geoipFile); err != nil {
		return fmt.Errorf("geoip download failed: %w", err)
	}
	return nil
}

// start launches the minimal Shadowsocks redirection engine. Current
// Transocks lines provide SS/aes-256-cfb, so a full Clash core is unnecessary.
func (e *engine) start(conn *connectResponse, mode string, tun bool, geoipURL string) error {
	return e.startConnections(conn)
}

func (e *engine) startDual(primary, secondary *connectResponse) error {
	return e.startConnections(primary, secondary)
}

func (e *engine) startConnections(connections ...*connectResponse) error {
	if len(connections) < 1 || len(connections) > 3 {
		return fmt.Errorf("session count must be between 1 and 3")
	}
	conn := connections[0]
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isRunningLocked() {
		return fmt.Errorf("engine already running")
	}
	// If any partial processes remained after another slot crashed, stop them
	// before spawning replacements so local ports never fail with EADDRINUSE.
	e.stopLocked()

	boot := selectedBoot(conn)
	if boot == nil || strings.EqualFold(boot.Proto, "Trojan") {
		return fmt.Errorf("lightweight engine requires a Shadowsocks line")
	}
	binary := cfgEngineBinary()
	if !fileExists(binary) {
		return fmt.Errorf("lightweight engine %s is not installed", binary)
	}
	startOne := func(connection *connectResponse, port int, path string, udp bool) (*managedProc, error) {
		selected := selectedBoot(connection)
		if selected == nil || strings.EqualFold(selected.Proto, "Trojan") {
			return nil, fmt.Errorf("lightweight engine requires a Shadowsocks line")
		}
		conf, err := json.MarshalIndent(map[string]any{
			"server": selected.Server, "server_port": selected.Port,
			"local_address": "0.0.0.0", "local_port": port,
			"password": selected.Password, "method": selected.Method,
			"timeout": 60, "mode": map[bool]string{true: "tcp_and_udp", false: "tcp_only"}[udp], "fast_open": false,
		}, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, conf, 0600); err != nil {
			return nil, err
		}
		args := []string{"-c", path}
		if udp {
			args = append([]string{"-u"}, args...)
		}
		cmd := exec.Command(binary, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		proc, err := startManagedProc(cmd)
		if err != nil {
			return nil, err
		}
		select {
		case <-proc.done:
			return nil, fmt.Errorf("ss-redir exited immediately during startup")
		case <-time.After(150 * time.Millisecond):
		}
		return proc, nil
	}
	if err := os.MkdirAll(engineDir, 0755); err != nil {
		return err
	}

	slotPorts := []int{mixedPort, dualPort, triplePort}
	slotPaths := []string{engineConf, engineDir + "/config-2.yaml", engineDir + "/config-3.yaml"}
	started := make([]*managedProc, 0, len(connections))
	for i, c := range connections {
		proc, err := startOne(c, slotPorts[i], slotPaths[i], true)
		if err != nil {
			for j := len(started) - 1; j >= 0; j-- {
				stopManagedProc(started[j], 3*time.Second)
			}
			return fmt.Errorf("ss-redir slot %d start failed: %w", i+1, err)
		}
		started = append(started, proc)
	}
	for i := len(connections); i < len(slotPaths); i++ {
		// Do not let speed-test helpers mistake a stale configuration for an
		// active authenticated session.
		_ = os.Remove(slotPaths[i])
	}

	e.procs = started
	e.ports = append([]int(nil), slotPorts[:len(connections)]...)
	e.connected = true
	e.lineName = conn.LineName
	e.lineID = conn.LineID
	e.server = boot.Server
	e.servers = nil
	e.endpoints = nil
	e.slotConfigs = nil
	e.sessionLines = nil
	for i, connection := range connections {
		if selected := selectedBoot(connection); selected != nil {
			endpoint := net.JoinHostPort(selected.Server, strconv.Itoa(selected.Port))
			e.servers = append(e.servers, selected.Server)
			e.endpoints = append(e.endpoints, endpoint)
			e.slotConfigs = append(e.slotConfigs, proxySlotConfig{
				Endpoint: endpoint,
				Method:   selected.Method,
				Password: selected.Password,
			})
		}
		e.sessionLines = append(e.sessionLines, sessionLineStatus{Slot: i + 1, LineID: connection.LineID, LineName: connection.LineName})
	}
	return nil
}

func (e *engine) serverAddresses() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.servers...)
}

func (e *engine) endpointAddresses() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.endpoints...)
}

func (e *engine) activeSlotConfigs() []proxySlotConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]proxySlotConfig(nil), e.slotConfigs...)
}

func (e *engine) listenPorts() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]int(nil), e.ports...)
}

func (e *engine) sessionLineStatuses() []sessionLineStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]sessionLineStatus(nil), e.sessionLines...)
}

func (e *engine) lineInfo() (int, string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lineID, e.lineName
}

func (e *engine) stopLocked() {
	for _, p := range e.procs {
		stopManagedProc(p, 3*time.Second)
	}
	e.procs = nil
	e.ports = nil
	e.endpoints = nil
	e.slotConfigs = nil
	e.connected = false
	e.lineName = ""
	e.lineID = 0
	e.server = ""
	e.servers = nil
	e.sessionLines = nil
}

func (e *engine) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopLocked()
}

func (e *engine) isRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.isRunningLocked()
}

func (e *engine) isDualRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.procs) >= 2 && e.procs[0].isAlive() && e.procs[1].isAlive()
}

func (e *engine) activeSessionCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	count := 0
	for _, p := range e.procs {
		if p.isAlive() {
			count++
		}
	}
	return count
}

func (e *engine) isRunningLocked() bool {
	if len(e.procs) == 0 {
		return false
	}
	for _, p := range e.procs {
		if !p.isAlive() {
			return false
		}
	}
	return true
}

// supervise restarts the engine if it died while we are still connected.
func (e *engine) supervise(onRestart func()) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		e.mu.Lock()
		connected := e.connected
		running := e.isRunningLocked()
		hasProcs := len(e.procs) > 0
		if connected && !running && hasProcs {
			e.stopLocked()
		}
		e.mu.Unlock()
		if connected && !running && hasProcs {
			logf("engine died, requesting restart")
			onRestart()
		}
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
