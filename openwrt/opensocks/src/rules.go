package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed default_rules.json
var defaultRulesJSON []byte

const (
	externalDomainsTTL = 24 * time.Hour
	chinaRoutesTTL     = 24 * time.Hour
)

type serviceGroup struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

type routingRules struct {
	ChinaDomains            []string       `json:"china_domains"`
	ServiceGroups           []serviceGroup `json:"service_groups"`
	HonorOfKingsDirectCIDRs []string       `json:"honor_of_kings_direct_cidrs"`
	PublicEncryptedDNS4     []string       `json:"public_encrypted_dns4"`
}

var (
	rulesMu               sync.RWMutex
	rulesGeneration       uint64
	defaultRules          routingRules
	activeRules           routingRules
	cnDomainHashes        []uint64
	serviceDomainGroupMap map[string][]int

	rulesFileCache struct {
		path     string
		hasStat  bool
		modTime  time.Time
		size     int64
		override routingRules
		loaded   bool
	}
	externalDomainsCache struct {
		url    string
		sha256 string
		at     time.Time
		hashes []uint64
	}
)

func init() {
	if err := json.Unmarshal(defaultRulesJSON, &defaultRules); err != nil {
		panic(fmt.Sprintf("invalid embedded default_rules.json: %v", err))
	}
	applyRoutingRulesLocked(defaultRules, nil)
}

func fnv1a64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func sortAndDedupeUint64(values []uint64) []uint64 {
	if len(values) == 0 {
		return nil
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	n := 0
	for _, v := range values {
		if n == 0 || values[n-1] != v {
			values[n] = v
			n++
		}
	}
	return values[:n]
}

func containsHash(sorted []uint64, target uint64) bool {
	idx := sort.Search(len(sorted), func(i int) bool { return sorted[i] >= target })
	return idx < len(sorted) && sorted[idx] == target
}

func cloneServiceGroups(src []serviceGroup) []serviceGroup {
	out := make([]serviceGroup, len(src))
	for i, g := range src {
		out[i] = serviceGroup{
			Name:    g.Name,
			Domains: append([]string(nil), g.Domains...),
		}
	}
	return out
}

func applyRoutingRulesLocked(rules routingRules, externalHashes []uint64) {
	activeRules = routingRules{
		ChinaDomains:            append([]string(nil), rules.ChinaDomains...),
		ServiceGroups:           cloneServiceGroups(rules.ServiceGroups),
		HonorOfKingsDirectCIDRs: append([]string(nil), rules.HonorOfKingsDirectCIDRs...),
		PublicEncryptedDNS4:     append([]string(nil), rules.PublicEncryptedDNS4...),
	}
	cnDomainSuffixes = append([]string(nil), activeRules.ChinaDomains...)
	chinaServiceGroups = cloneServiceGroups(activeRules.ServiceGroups)
	honorOfKingsDirectCIDRs = append([]string(nil), activeRules.HonorOfKingsDirectCIDRs...)
	publicEncryptedDNS4 = append([]string(nil), activeRules.PublicEncryptedDNS4...)

	hashes := make([]uint64, 0, len(activeRules.ChinaDomains)+len(externalHashes)+256)
	hashes = append(hashes, externalHashes...)
	for _, suffix := range activeRules.ChinaDomains {
		if d := normalizeDomainToken(suffix); d != "" {
			hashes = append(hashes, fnv1a64(d))
		}
	}
	groupMap := make(map[string][]int, 256)
	for idx, g := range activeRules.ServiceGroups {
		for _, suffix := range g.Domains {
			d := normalizeDomainToken(suffix)
			if d == "" {
				continue
			}
			hashes = append(hashes, fnv1a64(d))
			existing := groupMap[d]
			if len(existing) == 0 || existing[len(existing)-1] != idx {
				groupMap[d] = append(existing, idx)
			}
		}
	}
	cnDomainHashes = sortAndDedupeUint64(hashes)
	serviceDomainGroupMap = groupMap
}

func normalizeDomainToken(raw string) string {
	d := strings.Trim(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" {
		return ""
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if c <= ' ' || c >= 0x80 || c == '/' || c == '\\' {
			return ""
		}
	}
	return d
}

// parseDomainListReader streams dnsmasq (`server=/domain/dns`), v2ray-rules-dat
// (`domain:x`, `full:x`), Clash (`DOMAIN-SUFFIX,x`), and plain domain lists
// directly into a compact sorted []uint64 slice without holding raw strings.
func parseDomainListReader(r io.Reader) ([]uint64, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 256<<10)
	hashes := make([]uint64, 0, 1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		var candidate string
		switch {
		case strings.HasPrefix(line, "server=/") || strings.HasPrefix(line, "local=/"):
			rest := line[strings.IndexByte(line, '/')+1:]
			if end := strings.IndexByte(rest, '/'); end >= 0 {
				candidate = rest[:end]
			}
		case strings.HasPrefix(line, "domain:"):
			candidate = strings.TrimPrefix(line, "domain:")
		case strings.HasPrefix(line, "full:"):
			candidate = strings.TrimPrefix(line, "full:")
		case strings.HasPrefix(line, "DOMAIN-SUFFIX,") || strings.HasPrefix(line, "DOMAIN,"):
			parts := strings.Split(line, ",")
			if len(parts) >= 2 {
				candidate = parts[1]
			}
		case strings.ContainsAny(line, " \t,"):
			continue
		default:
			candidate = line
		}
		if d := normalizeDomainToken(candidate); d != "" {
			hashes = append(hashes, fnv1a64(d))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return sortAndDedupeUint64(hashes), nil
}

func parseDomainList(raw []byte) []uint64 {
	hashes, _ := parseDomainListReader(bytes.NewReader(raw))
	return hashes
}

func loadRulesOverride(path string) (routingRules, bool) {
	if path == "" {
		return routingRules{}, false
	}
	info, err := os.Stat(path)
	if err != nil {
		return routingRules{}, false
	}
	rulesMu.RLock()
	if rulesFileCache.loaded && rulesFileCache.path == path && rulesFileCache.hasStat &&
		rulesFileCache.modTime.Equal(info.ModTime()) && rulesFileCache.size == info.Size() {
		ov := rulesFileCache.override
		rulesMu.RUnlock()
		return ov, true
	}
	rulesMu.RUnlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return routingRules{}, false
	}
	var parsed routingRules
	if err := json.Unmarshal(raw, &parsed); err != nil {
		logf("warning: ignoring invalid rules file %s: %v", path, err)
		return routingRules{}, false
	}
	rulesMu.Lock()
	rulesFileCache.path = path
	rulesFileCache.hasStat = true
	rulesFileCache.modTime = info.ModTime()
	rulesFileCache.size = info.Size()
	rulesFileCache.override = parsed
	rulesFileCache.loaded = true
	rulesMu.Unlock()
	return parsed, true
}

func mergeRules(base, override routingRules) routingRules {
	merged := routingRules{
		ChinaDomains:            append([]string(nil), base.ChinaDomains...),
		ServiceGroups:           cloneServiceGroups(base.ServiceGroups),
		HonorOfKingsDirectCIDRs: append([]string(nil), base.HonorOfKingsDirectCIDRs...),
		PublicEncryptedDNS4:     append([]string(nil), base.PublicEncryptedDNS4...),
	}
	if len(override.ChinaDomains) > 0 {
		merged.ChinaDomains = append([]string(nil), override.ChinaDomains...)
	}
	if len(override.ServiceGroups) > 0 {
		merged.ServiceGroups = cloneServiceGroups(override.ServiceGroups)
	}
	if len(override.HonorOfKingsDirectCIDRs) > 0 {
		merged.HonorOfKingsDirectCIDRs = append([]string(nil), override.HonorOfKingsDirectCIDRs...)
	}
	if len(override.PublicEncryptedDNS4) > 0 {
		merged.PublicEncryptedDNS4 = append([]string(nil), override.PublicEncryptedDNS4...)
	}
	return merged
}

func loadExternalChinaDomains(cfg *settings) ([]uint64, error) {
	domainURL := strings.TrimSpace(cfg.ChinaDomainsURL)
	if domainURL == "" {
		return nil, nil
	}
	expectedHash := strings.ToLower(strings.TrimSpace(cfg.ChinaDomainsSHA256))
	rulesMu.RLock()
	if externalDomainsCache.url == domainURL && externalDomainsCache.sha256 == expectedHash &&
		len(externalDomainsCache.hashes) > 0 && time.Since(externalDomainsCache.at) < externalDomainsTTL {
		rulesMu.RUnlock()
		return nil, nil // refreshLocalRules already applied this list.
	}
	rulesMu.RUnlock()

	u, err := url.Parse(domainURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("invalid China domain URL %q", domainURL)
	}
	client := http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(domainURL)
	if err != nil {
		return nil, fmt.Errorf("China domain download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("China domain download failed: HTTP %d", resp.StatusCode)
	}

	const maxDomainListSize = 16 << 20
	limited := &io.LimitedReader{R: resp.Body, N: maxDomainListSize + 1}
	var reader io.Reader = limited
	var sum [sha256.Size]byte
	hasher := sha256.New()
	if expectedHash != "" {
		reader = io.TeeReader(reader, hasher)
	}
	parsed, err := parseDomainListReader(reader)
	if err != nil {
		return nil, fmt.Errorf("China domain parse failed: %w", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("China domain list exceeds %d bytes", maxDomainListSize)
	}
	if expectedHash != "" {
		copy(sum[:], hasher.Sum(nil))
		if fmt.Sprintf("%x", sum) != expectedHash {
			return nil, fmt.Errorf("China domain signature hash mismatch")
		}
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("China domain list is empty")
	}
	return parsed, nil
}

func refreshLocalRules(cfg *settings) uint64 {
	merged := defaultRules
	if override, ok := loadRulesOverride(cfg.RulesFile); ok {
		merged = mergeRules(merged, override)
	}
	// Match changing addresses and subdomains observed after the initial lookup.
	if include := splitConfigValues(cfg.IncludeDomains); len(include) > 0 {
		merged.ChinaDomains = append(append([]string(nil), merged.ChinaDomains...), include...)
	}
	rulesMu.Lock()
	defer rulesMu.Unlock()
	rulesGeneration++
	var cachedExternal []uint64
	if externalDomainsCache.url == strings.TrimSpace(cfg.ChinaDomainsURL) &&
		externalDomainsCache.sha256 == strings.ToLower(strings.TrimSpace(cfg.ChinaDomainsSHA256)) {
		cachedExternal = externalDomainsCache.hashes
	}
	applyRoutingRulesLocked(merged, cachedExternal)
	return rulesGeneration
}

func refreshRoutingRules(cfg *settings) {
	generation := refreshLocalRules(cfg)
	go refreshExternalRules(cfg, generation)
}

func refreshExternalRules(cfg *settings, generation uint64) {
	external, err := loadExternalChinaDomains(cfg)
	if err != nil {
		logf("warning: %v (using fallback rules)", err)
		return
	}
	rulesMu.Lock()
	defer rulesMu.Unlock()
	// A slow download from a previous connection must not replace newer rules.
	if rulesGeneration != generation || len(external) == 0 {
		return
	}
	externalDomainsCache.url = strings.TrimSpace(cfg.ChinaDomainsURL)
	externalDomainsCache.sha256 = strings.ToLower(strings.TrimSpace(cfg.ChinaDomainsSHA256))
	externalDomainsCache.at = time.Now()
	externalDomainsCache.hashes = external
	applyRoutingRulesLocked(activeRules, external)
}

func currentChinaDomains() []string {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	out := append([]string(nil), activeRules.ChinaDomains...)
	sort.Strings(out)
	return out
}

func currentServiceGroups() []serviceGroup {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return cloneServiceGroups(activeRules.ServiceGroups)
}

func currentHonorOfKingsDirectCIDRs() []string {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return append([]string(nil), activeRules.HonorOfKingsDirectCIDRs...)
}

func currentPublicEncryptedDNS4() []string {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return append([]string(nil), activeRules.PublicEncryptedDNS4...)
}
