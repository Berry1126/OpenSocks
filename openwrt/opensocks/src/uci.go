package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// uci access to /etc/config/opensocks. The daemon runs as root on OpenWrt,
// so shelling out to `uci` is the idiomatic and robust way to read/write config.

const (
	uciRoot       = "opensocks.settings"
	uciConfigPath = "/etc/config/opensocks"
)

var uciCache struct {
	mu      sync.Mutex
	valid   bool
	modTime time.Time
	size    int64
	values  map[string]string
}

func invalidateUCICache() {
	uciCache.mu.Lock()
	uciCache.valid = false
	uciCache.values = nil
	uciCache.mu.Unlock()
}

type settings struct {
	Token          string
	Mode           string
	Tun            bool
	FreeOnly       bool
	AutoConnect    bool
	AutoRoute      bool
	SessionCount   int
	Slot2LineID    int
	Slot3LineID    int
	Region         string
	ExcludeRegions string
	IncludeDomains string
	ExcludeDomains string
	IncludeCIDRs   string
	ExcludeCIDRs   string
	SelectedLineID int
	APIDomain      string
	ControlPort       int
	MobileEnabled     bool
	MobilePort        int
	GeoIPURL          string
	ChinaRoutesURL    string
	ChinaRoutesSHA256 string
	ChinaDomainsURL   string
	ChinaDomainsSHA256 string
	RulesFile         string
	EngineBinary      string
}

func readSettings() *settings {
	values := uciSnapshot()
	s := &settings{
		Mode:               "smart",
		Tun:                true,
		FreeOnly:           true,
		AutoConnect:        true,
		AutoRoute:          true,
		APIDomain:          "https://abscf2.fobwifi.com",
		ControlPort:        9091,
		MobileEnabled:      true,
		MobilePort:         9092,
		GeoIPURL:           "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb",
		ChinaRoutesURL:     envOr("OPENSOCKS_CHINA_ROUTES_URL", "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt"),
		ChinaRoutesSHA256:  envOr("OPENSOCKS_CHINA_ROUTES_SHA256", ""),
		ChinaDomainsURL:    envOr("OPENSOCKS_CHINA_DOMAINS_URL", "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf"),
		ChinaDomainsSHA256: envOr("OPENSOCKS_CHINA_DOMAINS_SHA256", ""),
		RulesFile:          envOr("OPENSOCKS_RULES_FILE", "/etc/opensocks/rules.json"),
		EngineBinary:       "/usr/bin/ss-redir",
		SessionCount:       1,
	}
	s.Token = loadSession()
	// One-time migration from releases that stored the session in UCI.
	if legacy := values["token"]; legacy != "" {
		if s.Token != "" {
			uciDelete("token")
		} else if err := saveSession(legacy); err == nil {
			s.Token = legacy
			uciDelete("token")
		}
	}
	if v := values["mode"]; v != "" {
		s.Mode = v
	}
	s.Tun = valueBool(values["tun"], s.Tun)
	s.FreeOnly = valueBool(values["free_only"], s.FreeOnly)
	s.AutoConnect = valueBool(values["auto_connect"], s.AutoConnect)
	s.AutoRoute = valueBool(values["auto_route"], s.AutoRoute)
	if n, err := strconv.Atoi(values["session_count"]); err == nil && n >= 1 && n <= 3 {
		s.SessionCount = n
	} else if valueBool(values["dual_session_experimental"], false) {
		// Compatibility with installations that enabled the former dual mode.
		s.SessionCount = 2
	}
	s.Region = values["region"]
	s.ExcludeRegions = values["exclude_regions"]
	s.IncludeDomains = values["include_domains"]
	s.ExcludeDomains = values["exclude_domains"]
	s.IncludeCIDRs = values["include_cidrs"]
	s.ExcludeCIDRs = values["exclude_cidrs"]
	if v := values["selected_line_id"]; v != "" {
		s.SelectedLineID, _ = strconv.Atoi(v)
	}
	if v := values["slot2_line_id"]; v != "" {
		s.Slot2LineID, _ = strconv.Atoi(v)
	}
	if v := values["slot3_line_id"]; v != "" {
		s.Slot3LineID, _ = strconv.Atoi(v)
	}
	if v := values["api_domain"]; v != "" {
		s.APIDomain = v
	}
	s.MobileEnabled = valueBool(values["mobile_enabled"], s.MobileEnabled)
	s.configurePorts(values)
	if v := values["geoip_url"]; v != "" {
		s.GeoIPURL = v
	}
	if v := values["china_routes_url"]; v != "" {
		s.ChinaRoutesURL = v
	}
	if v := values["china_routes_sha256"]; v != "" {
		s.ChinaRoutesSHA256 = v
	}
	if v := values["china_domains_url"]; v != "" {
		s.ChinaDomainsURL = v
	}
	if v := values["china_domains_sha256"]; v != "" {
		s.ChinaDomainsSHA256 = v
	}
	if v := values["rules_file"]; v != "" {
		s.RulesFile = v
	}
	if v := values["engine_binary"]; v != "" {
		s.EngineBinary = v
	}
	return s
}

func (s *settings) configurePorts(values map[string]string) {
	if n, err := strconv.Atoi(values["control_port"]); err == nil && n > 0 && n < 65536 {
		s.ControlPort = n
	}
	if n, err := strconv.Atoi(values["mobile_port"]); err == nil && n > 0 && n < 65536 && n != s.ControlPort {
		s.MobilePort = n
	}
	// A wildcard bind on the default mobile port would race the local API.
	if s.MobilePort == s.ControlPort {
		s.MobileEnabled = false
	}
}

// engine settings are read on demand so changes apply without daemon restart.
func cfgEngineBinary() string { return readSettings().EngineBinary }

func saveToken(token string) {
	if err := saveSession(token); err != nil {
		logf("could not update root-only session file: %v", err)
	}
}

var uciWriteMu sync.Mutex

func uciDelete(option string) {
	if err := saveSettings(map[string]string{option: ""}); err != nil {
		logf("could not remove legacy UCI option %s: %v", option, err)
	}
}

func saveSetting(key, value string) {
	if err := saveSettings(map[string]string{key: value}); err != nil {
		logf("could not save %s: %v", key, err)
	}
}

func saveSettings(values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	uciWriteMu.Lock()
	defer uciWriteMu.Unlock()
	// Stage each request separately. A failed set must not leave changes
	// for a later, unrelated commit to pick up.
	dir, err := os.MkdirTemp("", "opensocks-uci-")
	if err != nil {
		return fmt.Errorf("prepare UCI settings: %w", err)
	}
	defer os.RemoveAll(dir)
	for key, value := range values {
		if err := exec.Command("uci", "-q", "-t", dir, "set", uciRoot+"."+key+"="+value).Run(); err != nil {
			return fmt.Errorf("set UCI option %s: %w", key, err)
		}
	}
	if err := exec.Command("uci", "-q", "-t", dir, "commit", "opensocks").Run(); err != nil {
		return fmt.Errorf("commit UCI settings: %w", err)
	}
	invalidateUCICache()
	return nil
}

func cloneStringMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func uciSnapshot() map[string]string {
	var statMod time.Time
	var statSize int64
	hasStat := false
	if info, err := os.Stat(uciConfigPath); err == nil {
		statMod, statSize, hasStat = info.ModTime(), info.Size(), true
		uciCache.mu.Lock()
		if uciCache.valid && uciCache.modTime.Equal(statMod) && uciCache.size == statSize {
			cached := cloneStringMap(uciCache.values)
			uciCache.mu.Unlock()
			return cached
		}
		uciCache.mu.Unlock()
	}

	out, err := exec.Command("uci", "-q", "show", uciRoot).Output()
	if err != nil {
		return map[string]string{}
	}
	values := parseUCISettings(string(out))
	if hasStat {
		uciCache.mu.Lock()
		uciCache.valid = true
		uciCache.modTime = statMod
		uciCache.size = statSize
		uciCache.values = cloneStringMap(values)
		uciCache.mu.Unlock()
	}
	return values
}

// uci show quotes each value, including literal newlines from LuCI textareas.
// Only a newline outside quotes ends an option. List items are space-separated.
func parseUCISettings(out string) map[string]string {
	values := map[string]string{}
	const prefix = uciRoot + "."
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	var record strings.Builder
	quoted := false
	for i := 0; i < len(out); i++ {
		switch {
		case out[i] == '\'':
			quoted = !quoted
		case !quoted && out[i] == '\\' && i+1 < len(out) && out[i+1] == '\'':
			i++
			record.WriteByte('\'')
		case !quoted && out[i] == '\n':
			key, value, ok := strings.Cut(record.String(), "=")
			if ok && strings.HasPrefix(key, prefix) {
				values[strings.TrimPrefix(key, prefix)] = value
			}
			record.Reset()
		default:
			record.WriteByte(out[i])
		}
	}
	return values
}

func valueBool(v string, def bool) bool {
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes"
}
