package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed default_rules.json
var defaultRulesJSON []byte

type serviceGroup struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

type routingRules struct {
	ChinaDomains             []string       `json:"china_domains"`
	ServiceGroups            []serviceGroup `json:"service_groups"`
	HonorOfKingsDirectCIDRs  []string       `json:"honor_of_kings_direct_cidrs"`
	PublicEncryptedDNS4      []string       `json:"public_encrypted_dns4"`
}

var (
	rulesMu               sync.RWMutex
	defaultRules          routingRules
	activeRules           routingRules
	cnDomainSuffixSet     map[string]struct{}
	serviceDomainGroupMap map[string][]int

	rulesFileCache struct {
		path    string
		hasStat bool
		modTime time.Time
		size    int64
		override routingRules
		loaded  bool
	}
	externalDomainsCache struct {
		url      string
		sha256   string
		at       time.Time
		domains  map[string]struct{}
	}
)

func init() {
	if err := json.Unmarshal(defaultRulesJSON, &defaultRules); err != nil {
		panic(fmt.Sprintf("invalid embedded default_rules.json: %v", err))
	}
	applyRoutingRulesLocked(defaultRules, nil)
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

func applyRoutingRulesLocked(rules routingRules, externalDomains map[string]struct{}) {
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

	domainSet := make(map[string]struct{}, len(activeRules.ChinaDomains)+len(externalDomains)+128)
	for _, suffix := range activeRules.ChinaDomains {
		if d := normalizeDomainToken(suffix); d != "" {
			domainSet[d] = struct{}{}
		}
	}
	for d := range externalDomains {
		domainSet[d] = struct{}{}
	}
	groupMap := make(map[string][]int, 256)
	for idx, g := range activeRules.ServiceGroups {
		for _, suffix := range g.Domains {
			d := normalizeDomainToken(suffix)
			if d == "" {
				continue
			}
			domainSet[d] = struct{}{}
			existing := groupMap[d]
			if len(existing) == 0 || existing[len(existing)-1] != idx {
				groupMap[d] = append(existing, idx)
			}
		}
	}
	cnDomainSuffixSet = domainSet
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

// parseDomainList parses dnsmasq (`server=/domain/dns`), v2ray-rules-dat
// (`domain:x`, `full:x`), Clash (`DOMAIN-SUFFIX,x`), and plain domain lists.
func parseDomainList(raw []byte) map[string]struct{} {
	out := make(map[string]struct{}, 1024)
	for _, lineBytes := range bytes.Split(raw, []byte{'\n'}) {
		line := strings.TrimSpace(string(lineBytes))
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
			out[d] = struct{}{}
		}
	}
	return out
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

func loadExternalChinaDomains(cfg *settings) (map[string]struct{}, error) {
	domainURL := strings.TrimSpace(cfg.ChinaDomainsURL)
	if domainURL == "" {
		return nil, nil
	}
	expectedHash := strings.ToLower(strings.TrimSpace(cfg.ChinaDomainsSHA256))
	rulesMu.RLock()
	if externalDomainsCache.url == domainURL && externalDomainsCache.sha256 == expectedHash &&
		len(externalDomainsCache.domains) > 0 && time.Since(externalDomainsCache.at) < time.Hour {
		cached := externalDomainsCache.domains
		rulesMu.RUnlock()
		return cached, nil
	}
	rulesMu.RUnlock()

	u, err := url.Parse(domainURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("invalid China domain URL %q", domainURL)
	}
	path := filepath.Join(engineDir, "china_domains.txt")
	if expectedHash != "" {
		if !verifiedFile(path, expectedHash) {
			_ = os.Remove(path)
			if err := download(domainURL, path); err != nil {
				return nil, fmt.Errorf("China domain download failed: %w", err)
			}
		}
		if !verifiedFile(path, expectedHash) {
			_ = os.Remove(path)
			return nil, fmt.Errorf("China domain signature hash mismatch")
		}
	} else {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Size() == 0 {
			_ = os.Remove(path)
			if err := download(domainURL, path); err != nil {
				return nil, fmt.Errorf("China domain download failed: %w", err)
			}
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parsed := parseDomainList(b)
	if len(parsed) == 0 {
		return nil, fmt.Errorf("China domain list is empty")
	}
	rulesMu.Lock()
	externalDomainsCache.url = domainURL
	externalDomainsCache.sha256 = expectedHash
	externalDomainsCache.at = time.Now()
	externalDomainsCache.domains = parsed
	rulesMu.Unlock()
	return parsed, nil
}

func refreshRoutingRules(cfg *settings) {
	if cfg == nil {
		cfg = readSettings()
	}
	merged := defaultRules
	if override, ok := loadRulesOverride(cfg.RulesFile); ok {
		merged = mergeRules(merged, override)
	}
	var external map[string]struct{}
	if cfg.ChinaDomainsURL != "" {
		var err error
		external, err = loadExternalChinaDomains(cfg)
		if err != nil {
			logf("warning: %v (using fallback rules)", err)
		}
	}
	rulesMu.Lock()
	applyRoutingRulesLocked(merged, external)
	rulesMu.Unlock()
}

func currentChinaDomains() []string {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	out := make([]string, 0, len(cnDomainSuffixSet))
	for d := range cnDomainSuffixSet {
		out = append(out, d)
	}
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
