package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Lightweight transparent routing for firewall4-based OpenWrt. ss-redir
// receives only TCP flows selected by this nftables chain. Smart mode uses a
// compact CIDR list instead of loading a MaxMind database into a large engine.

const dynamicRouteTTL = 30 * time.Minute

var dynamicRouteTimeout = fmt.Sprintf("%dm", dynamicRouteTTL/time.Minute)

// Initialized from default_rules.json and refreshed dynamically via rules.go.
var (
	honorOfKingsDirectCIDRs []string
	publicEncryptedDNS4     []string
	chinaServiceGroups      []serviceGroup
)

// Startup recovery, explicit connect and the routing watchdog may converge at
// the same time. Serialize complete table replacement so nft never appends a
// second copy of the rules to a table another goroutine just created.
var redirectMu sync.Mutex

func setupRedirect(mode string, proxyServers []string, sessionCount int) error {
	redirectMu.Lock()
	defer redirectMu.Unlock()
	cfg := readSettings()
	proxyIPs := make([]string, 0, len(proxyServers))
	seenProxyIP := map[string]bool{}
	for _, server := range proxyServers {
		if ip := resolveIPv4(server); ip != "" && !seenProxyIP[ip] {
			seenProxyIP[ip] = true
			proxyIPs = append(proxyIPs, ip)
		}
	}
	var cidrs []string
	var domainIPs []string
	serviceIPs := map[string][]string{}
	var groups []serviceGroup
	if mode != "global" {
		refreshRoutingRules(cfg)
		groups = currentServiceGroups()
		var err error
		cidrs, err = loadChinaRoutes(cfg)
		if err != nil {
			return err
		}
		domainIPs, serviceIPs = cachedRoutingIPs(cfg)
	} else {
		groups = currentServiceGroups()
	}

	var script strings.Builder
	tcpRedirect := fmt.Sprintf("redirect to :%d", mixedPort)
	udpRedirect := fmt.Sprintf("meta mark set 0x51 tproxy ip to :%d accept", mixedPort)
	if sessionCount == 2 {
		tcpRedirect = "numgen random mod 2 vmap { 0 : jump tcp_slot1, 1 : jump tcp_slot2 }"
		udpRedirect = "symhash mod 2 vmap { 0 : jump udp_slot1, 1 : jump udp_slot2 }"
	} else if sessionCount >= 3 {
		tcpRedirect = "numgen random mod 3 vmap { 0 : jump tcp_slot1, 1 : jump tcp_slot2, 2 : jump tcp_slot3 }"
		udpRedirect = "symhash mod 3 vmap { 0 : jump udp_slot1, 1 : jump udp_slot2, 2 : jump udp_slot3 }"
	}
	script.WriteString("table inet opensocks {\n")
	script.WriteString(" counter proxy_up {}\n counter proxy_down {}\n")
	if len(proxyIPs) > 0 {
		writeIPv4Set(&script, "proxy_servers4", proxyIPs)
	}
	honorCounter := "svc_other_china"
	for _, group := range groups {
		if group.Name == "honor_of_kings" {
			honorCounter = "svc_honor_of_kings"
		}
		script.WriteString(" counter svc_" + group.Name + "_up {}\n counter svc_" + group.Name + "_down {}\n")
	}
	script.WriteString(" counter svc_other_china_up {}\n counter svc_other_china_down {}\n")
	if sessionCount >= 2 {
		script.WriteString(fmt.Sprintf(" chain tcp_slot1 { meta l4proto tcp counter redirect to :%d; }\n", mixedPort))
		script.WriteString(fmt.Sprintf(" chain tcp_slot2 { meta l4proto tcp counter redirect to :%d; }\n", dualPort))
		if sessionCount >= 3 {
			script.WriteString(fmt.Sprintf(" chain tcp_slot3 { meta l4proto tcp counter redirect to :%d; }\n", triplePort))
		}
		script.WriteString(fmt.Sprintf(" chain udp_slot1 { meta l4proto udp counter meta mark set 0x51 tproxy ip to :%d accept; }\n", mixedPort))
		script.WriteString(fmt.Sprintf(" chain udp_slot2 { meta l4proto udp counter meta mark set 0x51 tproxy ip to :%d accept; }\n", dualPort))
		if sessionCount >= 3 {
			script.WriteString(fmt.Sprintf(" chain udp_slot3 { meta l4proto udp counter meta mark set 0x51 tproxy ip to :%d accept; }\n", triplePort))
		}
	}
	if mode != "global" {
		script.WriteString(" set cn4 { type ipv4_addr; flags interval; auto-merge; elements = {\n")
		script.WriteString(strings.Join(cidrs, ",\n"))
		script.WriteString("\n } }\n")
		script.WriteString(" set domain4 { type ipv4_addr; flags timeout; timeout " + dynamicRouteTimeout + ";")
		if len(domainIPs) > 0 {
			script.WriteString(" elements = { " + strings.Join(domainIPs, ", ") + " }")
		}
		script.WriteString(" }\n")
		writeIPv4Set(&script, "include4", validCIDRs(cfg.IncludeCIDRs))
		writeIPv4Set(&script, "exclude4", validCIDRs(cfg.ExcludeCIDRs))
		writeIPv4Set(&script, "svc_honor_direct4", currentHonorOfKingsDirectCIDRs())
		writeIPv4Set(&script, "encrypted_dns4", currentPublicEncryptedDNS4())
		for _, group := range groups {
			writeDynamicIPv4Set(&script, "svc_"+group.Name+"4", serviceIPs[group.Name])
		}
	}
	if mode != "global" {
		lan := detectLANDevice()
		script.WriteString(" chain dns_capture { type nat hook prerouting priority dstnat - 10; policy accept;\n")
		script.WriteString("  iifname \"" + lan + "\" meta l4proto udp udp dport 53 counter redirect to :53\n")
		script.WriteString("  iifname \"" + lan + "\" meta l4proto tcp tcp dport 53 counter redirect to :53\n")
		script.WriteString(" }\n chain smart_leak_guard { type filter hook forward priority mangle - 2; policy accept;\n")
		script.WriteString("  iifname \"" + lan + "\" meta nfproto ipv6 meta l4proto { tcp, udp } counter reject\n")
		script.WriteString("  iifname \"" + lan + "\" meta l4proto { tcp, udp } th dport 853 counter reject\n")
		script.WriteString("  iifname \"" + lan + "\" ip daddr @encrypted_dns4 meta l4proto { tcp, udp } th dport 443 counter reject\n")
		script.WriteString(" }\n")
	}
	lan := detectLANDevice()
	script.WriteString(" chain prerouting { type nat hook prerouting priority dstnat - 1; policy accept;\n")
	script.WriteString("  iifname != \"" + lan + "\" return\n")
	script.WriteString("  ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n")
	if len(proxyIPs) > 0 {
		script.WriteString("  ip daddr @proxy_servers4 return\n")
	}
	if mode == "global" {
		script.WriteString("  meta l4proto tcp counter " + tcpRedirect + "\n")
	} else {
		script.WriteString("  ip daddr @exclude4 return\n")
		script.WriteString("  ip daddr @svc_honor_direct4 meta l4proto tcp counter " + tcpRedirect + "\n")
		script.WriteString("  ip daddr @domain4 meta l4proto tcp counter " + tcpRedirect + "\n")
		script.WriteString("  ip daddr @include4 meta l4proto tcp counter " + tcpRedirect + "\n")
		script.WriteString("  ip daddr @cn4 meta l4proto tcp counter " + tcpRedirect + "\n")
	}
	script.WriteString(" }\n")
	// ss-redir receives UDP through TPROXY. 王者荣耀 uses UDP for PVP, so
	// redirecting TCP alone leaves the actual match outside the China route.
	script.WriteString(" chain prerouting_udp { type filter hook prerouting priority mangle; policy accept;\n")
	script.WriteString("  iifname != \"" + lan + "\" return\n")
	script.WriteString("  ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n")
	if len(proxyIPs) > 0 {
		script.WriteString("  ip daddr @proxy_servers4 return\n")
	}
	if mode == "global" {
		script.WriteString("  meta l4proto udp counter " + udpRedirect + "\n")
	} else {
		script.WriteString("  ip daddr @exclude4 return\n")
		script.WriteString("  ip daddr @svc_honor_direct4 meta l4proto udp counter " + udpRedirect + "\n")
		script.WriteString("  ip daddr @domain4 meta l4proto udp counter " + udpRedirect + "\n")
		script.WriteString("  ip daddr @include4 meta l4proto udp counter " + udpRedirect + "\n")
		script.WriteString("  ip daddr @cn4 meta l4proto udp counter " + udpRedirect + "\n")
	}
	script.WriteString(" }\n")
	if mode != "global" {
		script.WriteString(" chain force_china_tcp { type filter hook forward priority filter - 1; policy accept;\n")
		script.WriteString("  ip daddr @exclude4 return\n")
		script.WriteString("  iifname \"" + lan + "\" ip daddr @domain4 udp dport 443 counter reject\n")
		script.WriteString("  iifname \"" + lan + "\" ip daddr @cn4 udp dport 443 counter reject\n }\n")
	}
	if mode != "global" {
		script.WriteString(" chain service_up { type filter hook input priority filter - 3; policy accept;\n")
		script.WriteString("  iifname \"" + lan + "\" ct original ip daddr @svc_honor_direct4 counter name " + honorCounter + "_up return\n")
		for _, group := range groups {
			script.WriteString("  iifname \"" + lan + "\" ct original ip daddr @svc_" + group.Name + "4 counter name svc_" + group.Name + "_up return\n")
		}
		script.WriteString("  iifname \"" + lan + "\" ct original ip daddr @domain4 counter name svc_other_china_up return\n")
		script.WriteString("  iifname \"" + lan + "\" ct original ip daddr @include4 counter name svc_other_china_up return\n")
		script.WriteString("  iifname \"" + lan + "\" ct original ip daddr @cn4 counter name svc_other_china_up\n")
		script.WriteString("}\n chain service_down { type filter hook output priority filter - 3; policy accept;\n")
		script.WriteString("  oifname \"" + lan + "\" ct original ip daddr @svc_honor_direct4 counter name " + honorCounter + "_down return\n")
		for _, group := range groups {
			script.WriteString("  oifname \"" + lan + "\" ct original ip daddr @svc_" + group.Name + "4 counter name svc_" + group.Name + "_down return\n")
		}
		script.WriteString("  oifname \"" + lan + "\" ct original ip daddr @domain4 counter name svc_other_china_down return\n")
		script.WriteString("  oifname \"" + lan + "\" ct original ip daddr @include4 counter name svc_other_china_down return\n")
		script.WriteString("  oifname \"" + lan + "\" ct original ip daddr @cn4 counter name svc_other_china_down\n")
		script.WriteString("}\n")
	}
	if len(proxyIPs) > 0 {
		script.WriteString(" chain traffic_out { type filter hook output priority filter - 2; policy accept; ip daddr @proxy_servers4 counter name proxy_up; }\n")
		script.WriteString(" chain traffic_in { type filter hook input priority filter - 2; policy accept; ip saddr @proxy_servers4 counter name proxy_down; }\n")
	}
	script.WriteString("}\n")

	teardownRedirectLocked()
	if err := setupTPROXYRoute(); err != nil {
		return err
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		teardownTPROXYRoute()
		return fmt.Errorf("nftables setup failed: %w (%s)", err, truncate(string(out), 500))
	}
	if mode != "global" {
		dynamicElements = make(map[string]time.Time)
		rememberDynamicElements("domain4", domainIPs)
		for _, group := range groups {
			rememberDynamicElements("svc_"+group.Name+"4", serviceIPs[group.Name])
		}
	}
	setIntegrationAppliedCache(true)
	return nil
}

func resolveHostIPMap(hosts []string) map[string][]string {
	unique := make([]string, 0, len(hosts))
	seenHost := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		h := strings.ToLower(strings.TrimSpace(host))
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		unique = append(unique, h)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	jobs := make(chan string)
	type resolved struct {
		host string
		ips  []string
	}
	results := make(chan resolved, len(unique))
	workers := 16
	if len(unique) < workers {
		workers = len(unique)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
				if err != nil {
					continue
				}
				var v4 []string
				for _, ip := range ips {
					if ip.To4() != nil {
						v4 = append(v4, ip.String())
					}
				}
				if len(v4) > 0 {
					results <- resolved{host: host, ips: v4}
				}
			}
		}()
	}
	go func() {
		for _, host := range unique {
			jobs <- host
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	out := make(map[string][]string, len(unique))
	for item := range results {
		out[item.host] = item.ips
	}
	return out
}

func resolveProxyDomains(cfg *settings) []string {
	excluded := splitConfigValues(cfg.ExcludeDomains)
	hosts := splitConfigValues(cfg.IncludeDomains)
	for _, group := range currentServiceGroups() {
		hosts = append(hosts, group.Domains...)
	}
	filtered := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if !domainMatchesAny(host, excluded) {
			filtered = append(filtered, host)
		}
	}
	resolved := resolveHostIPMap(filtered)
	seen := make(map[string]bool, len(resolved)*2)
	for _, ips := range resolved {
		for _, ip := range ips {
			seen[ip] = true
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

var routingIPCache struct {
	sync.Mutex
	at       time.Time
	key      string
	domains  []string
	services map[string][]string
}

// cachedRoutingIPs keeps server switching cheap. Domain classification does
// not depend on the selected proxy server, so resolving service and include
// hosts once per cache window avoids startup latency and memory spikes.
// Large external China domain lists are matched dynamically via dns_observer.
func cachedRoutingIPs(cfg *settings) ([]string, map[string][]string) {
	groups := currentServiceGroups()
	key := cfg.IncludeDomains + "\x00" + cfg.ExcludeDomains + "\x00" + cfg.RulesFile
	routingIPCache.Lock()
	defer routingIPCache.Unlock()
	if routingIPCache.key == key && (len(routingIPCache.domains) > 0 || len(groups) == 0) && time.Since(routingIPCache.at) < 10*time.Minute {
		return append([]string(nil), routingIPCache.domains...), cloneServiceIPs(routingIPCache.services)
	}

	excluded := splitConfigValues(cfg.ExcludeDomains)
	allHosts := make([]string, 0, 192)
	domainHosts := make([]string, 0, 192)
	for _, h := range splitConfigValues(cfg.IncludeDomains) {
		if !domainMatchesAny(h, excluded) {
			domainHosts = append(domainHosts, h)
			allHosts = append(allHosts, h)
		}
	}
	groupHosts := make(map[string][]string, len(groups))
	for _, group := range groups {
		filtered := make([]string, 0, len(group.Domains))
		for _, host := range group.Domains {
			if !domainMatchesAny(host, excluded) {
				filtered = append(filtered, host)
				domainHosts = append(domainHosts, host)
				allHosts = append(allHosts, host)
			}
		}
		groupHosts[group.Name] = filtered
	}

	resolved := resolveHostIPMap(allHosts)

	domainSeen := make(map[string]bool, len(resolved)*2)
	for _, host := range domainHosts {
		for _, ip := range resolved[strings.ToLower(strings.TrimSpace(host))] {
			domainSeen[ip] = true
		}
	}
	domains := make([]string, 0, len(domainSeen))
	for ip := range domainSeen {
		domains = append(domains, ip)
	}
	sort.Strings(domains)

	services := make(map[string][]string, len(groups))
	for _, group := range groups {
		svcSeen := map[string]bool{}
		for _, host := range groupHosts[group.Name] {
			for _, ip := range resolved[strings.ToLower(strings.TrimSpace(host))] {
				svcSeen[ip] = true
			}
		}
		ips := make([]string, 0, len(svcSeen))
		for ip := range svcSeen {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		services[group.Name] = ips
	}

	// Shared CDN addresses may legitimately serve multiple products. Preserve
	// every association; ordered nft rules select one group per connection.
	routingIPCache.key, routingIPCache.at = key, time.Now()
	routingIPCache.domains = append([]string(nil), domains...)
	routingIPCache.services = cloneServiceIPs(services)
	return domains, services
}

func cloneServiceIPs(source map[string][]string) map[string][]string {
	out := make(map[string][]string, len(source))
	for name, ips := range source {
		out[name] = append([]string(nil), ips...)
	}
	return out
}

func refreshDomainRoutes() {
	config := readSettings()
	ips, services := cachedRoutingIPs(config)
	if len(ips) == 0 {
		return
	}
	sets := map[string][]string{"domain4": ips}
	for _, group := range currentServiceGroups() {
		if values := services[group.Name]; len(values) > 0 {
			sets["svc_"+group.Name+"4"] = values
		}
	}
	addDynamicElements(sets)
}

// Protected by redirectMu. The cache belongs to one smart-mode table only.
// A nil map means there are no dynamic nft sets to update.
var dynamicElements map[string]time.Time

func rememberDynamicElements(set string, values []string) {
	now := time.Now()
	for _, value := range values {
		dynamicElements[set+"\x00"+value] = now
	}
}

func pendingDynamicElements(sets map[string][]string, now time.Time) map[string][]string {
	for key, last := range dynamicElements {
		if now.Sub(last) >= dynamicRouteTTL {
			delete(dynamicElements, key)
		}
	}
	pending := map[string][]string{}
	for set, values := range sets {
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			if _, exists := dynamicElements[set+"\x00"+value]; !exists && !seen[value] {
				pending[set] = append(pending[set], value)
				seen[value] = true
			}
		}
	}
	return pending
}

func addDynamicElements(sets map[string][]string) {
	if len(sets) == 0 {
		return
	}
	redirectMu.Lock()
	defer redirectMu.Unlock()
	if dynamicElements == nil {
		return
	}
	pending := pendingDynamicElements(sets, time.Now())
	if len(pending) == 0 {
		return
	}
	var batch strings.Builder
	for set, values := range pending {
		batch.WriteString("add element inet opensocks " + set + " { ")
		writeTimedElements(&batch, values)
		batch.WriteString(" }\n")
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(batch.String())
	if cmd.Run() == nil {
		for set, values := range pending {
			rememberDynamicElements(set, values)
		}
	}
}

func writeTimedElements(script *strings.Builder, values []string) {
	for i, value := range values {
		if i > 0 {
			script.WriteString(", ")
		}
		script.WriteString(value + " timeout " + dynamicRouteTimeout)
	}
}

func writeDynamicIPv4Set(script *strings.Builder, name string, values []string) {
	script.WriteString(" set " + name + " { type ipv4_addr; flags timeout; timeout " + dynamicRouteTimeout + ";")
	if len(values) > 0 {
		script.WriteString(" elements = { ")
		writeTimedElements(script, values)
		script.WriteString(" }")
	}
	script.WriteString(" }\n")
}

func domainMatchesPattern(host, pattern string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p := strings.Trim(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if h == "" || p == "" {
		return false
	}
	return h == p || strings.HasSuffix(h, "."+p)
}

func domainMatchesAny(host string, patterns []string) bool {
	for _, pattern := range patterns {
		if domainMatchesPattern(host, pattern) {
			return true
		}
	}
	return false
}

func splitConfigValues(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
}

func validCIDRs(value string) []string {
	var out []string
	for _, v := range splitConfigValues(value) {
		if ip, n, err := net.ParseCIDR(v); err == nil && ip.To4() != nil {
			out = append(out, n.String())
		}
	}
	return out
}

func writeIPv4Set(script *strings.Builder, name string, cidrs []string) {
	script.WriteString(" set " + name + " { type ipv4_addr; flags interval; auto-merge;")
	if len(cidrs) > 0 {
		script.WriteString(" elements = { " + strings.Join(cidrs, ", ") + " }")
	}
	script.WriteString(" }\n")
}

var integrationStateCache struct {
	sync.Mutex
	applied bool
	at      time.Time
}

func setIntegrationAppliedCache(applied bool) {
	integrationStateCache.Lock()
	integrationStateCache.applied = applied
	integrationStateCache.at = time.Now()
	integrationStateCache.Unlock()
}

func networkIntegrationState() (string, bool) {
	device := detectLANDevice()
	integrationStateCache.Lock()
	if !integrationStateCache.at.IsZero() && time.Since(integrationStateCache.at) < 3*time.Second {
		applied := integrationStateCache.applied
		integrationStateCache.Unlock()
		return device, applied
	}
	integrationStateCache.Unlock()
	err := exec.Command("nft", "list", "chain", "inet", "opensocks", "prerouting").Run()
	applied := err == nil
	setIntegrationAppliedCache(applied)
	return device, applied
}

var lanDeviceCache struct {
	sync.Mutex
	device  string
	hasStat bool
	modTime time.Time
	size    int64
	at      time.Time
}

func detectLANDevice() string {
	var statMod time.Time
	var statSize int64
	hasStat := false
	if info, err := os.Stat("/etc/config/network"); err == nil {
		statMod, statSize, hasStat = info.ModTime(), info.Size(), true
	}
	lanDeviceCache.Lock()
	if lanDeviceCache.device != "" {
		if hasStat && lanDeviceCache.hasStat && lanDeviceCache.modTime.Equal(statMod) && lanDeviceCache.size == statSize {
			dev := lanDeviceCache.device
			lanDeviceCache.Unlock()
			return dev
		}
		if !hasStat && time.Since(lanDeviceCache.at) < 30*time.Second {
			dev := lanDeviceCache.device
			lanDeviceCache.Unlock()
			return dev
		}
	}
	lanDeviceCache.Unlock()

	device := "br-lan"
	for _, key := range []string{"network.lan.device", "network.lan.ifname"} {
		if out, err := exec.Command("uci", "-q", "get", key).Output(); err == nil {
			if value := strings.TrimSpace(string(out)); value != "" && !strings.ContainsAny(value, " \t\n\";{}") {
				device = value
				break
			}
		}
	}
	lanDeviceCache.Lock()
	lanDeviceCache.device = device
	lanDeviceCache.hasStat = hasStat
	lanDeviceCache.modTime = statMod
	lanDeviceCache.size = statSize
	lanDeviceCache.at = time.Now()
	lanDeviceCache.Unlock()
	return device
}

func teardownRedirect() {
	redirectMu.Lock()
	defer redirectMu.Unlock()
	teardownRedirectLocked()
}

func teardownRedirectLocked() {
	dynamicElements = nil
	exec.Command("nft", "delete", "table", "inet", "opensocks").Run()
	teardownTPROXYRoute()
	setIntegrationAppliedCache(false)
}

func setupTPROXYRoute() error {
	teardownTPROXYRoute()
	if out, err := exec.Command("ip", "rule", "add", "pref", "100", "fwmark", "0x51/0xff", "lookup", "100").CombinedOutput(); err != nil {
		return fmt.Errorf("UDP policy rule setup failed: %w (%s)", err, truncate(string(out), 300))
	}
	if out, err := exec.Command("ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "100").CombinedOutput(); err != nil {
		teardownTPROXYRoute()
		return fmt.Errorf("UDP policy route setup failed: %w (%s)", err, truncate(string(out), 300))
	}
	return nil
}

func teardownTPROXYRoute() {
	_ = exec.Command("ip", "rule", "del", "pref", "100", "fwmark", "0x51/0xff", "lookup", "100").Run()
	_ = exec.Command("ip", "route", "flush", "table", "100").Run()
}

func resolveIPv4(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.String()
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String()
		}
	}
	return ""
}

func chinaRoutesStale() bool {
	info, err := os.Stat(filepath.Join(engineDir, "china_ip_list.txt"))
	if err != nil || info.Size() == 0 {
		return true
	}
	return time.Since(info.ModTime()) >= chinaRoutesTTL
}

func loadChinaRoutes(cfg *settings) ([]string, error) {
	routeURL := strings.TrimSpace(cfg.ChinaRoutesURL)
	u, err := url.Parse(routeURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("invalid China route URL %q", routeURL)
	}
	expectedHash := strings.ToLower(strings.TrimSpace(cfg.ChinaRoutesSHA256))
	path := filepath.Join(engineDir, "china_ip_list.txt")
	if expectedHash != "" {
		if !verifiedFile(path, expectedHash) {
			_ = os.Remove(path)
			if err := download(routeURL, path); err != nil {
				return nil, fmt.Errorf("China route download failed: %w", err)
			}
		}
		if !verifiedFile(path, expectedHash) {
			_ = os.Remove(path)
			return nil, fmt.Errorf("China route signature hash mismatch")
		}
	} else {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Size() == 0 {
			_ = os.Remove(path)
			if err := download(routeURL, path); err != nil {
				return nil, fmt.Errorf("China route download failed: %w", err)
			}
		} else if time.Since(info.ModTime()) >= chinaRoutesTTL {
			if err := download(routeURL, path); err != nil {
				logf("warning: China route refresh failed (using cached list): %v", err)
			}
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Fields(string(b))
	cidrs := make([]string, 0, len(lines))
	for _, value := range lines {
		if ip, network, err := net.ParseCIDR(value); err == nil && ip.To4() != nil {
			cidrs = append(cidrs, network.String())
		}
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("China route list is empty")
	}
	return cidrs, nil
}

func verifiedFile(path, expected string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)) == expected
}

// download atomically fetches a small runtime data file.
func download(url, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return err
	}
	client := http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	tmp := dest + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	const maxDownloadSize = 16 << 20
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxDownloadSize+1))
	if err != nil || n > maxDownloadSize {
		f.Close()
		os.Remove(tmp)
		if err != nil {
			return err
		}
		return fmt.Errorf("download exceeds %d bytes", maxDownloadSize)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}

func decodeJSONBody(r io.Reader, v any) error {
	return json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(v)
}
