package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const trafficStorePath = "/etc/opensocks/traffic.json"
const serviceTrafficSchema = 2

var (
	allCountersRE        = regexp.MustCompile(`(?s)counter ([a-zA-Z0-9_]+) \{.*?bytes ([0-9]+)`)
	lastTrafficQueryUnix atomic.Int64
)

type serviceTraffic struct {
	Up    uint64 `json:"up_bytes"`
	Down  uint64 `json:"down_bytes"`
	Total uint64 `json:"total_bytes"`
}
type persistedTraffic struct {
	Up            uint64                     `json:"up_bytes"`
	Down          uint64                     `json:"down_bytes"`
	Total         uint64                     `json:"total_bytes"`
	Services      map[string]*serviceTraffic `json:"services"`
	ServiceSchema int                        `json:"service_schema"`
	UpdatedAt     time.Time                  `json:"updated_at"`
}

var trafficState struct {
	sync.Mutex
	Data             persistedTraffic
	UpRate, DownRate float64
}

func readNFTCounters() (map[string]uint64, bool) {
	out, err := exec.Command("nft", "list", "counters", "table", "inet", "opensocks").Output()
	if err != nil {
		return nil, false
	}
	result := map[string]uint64{}
	for _, m := range allCountersRE.FindAllSubmatch(out, -1) {
		v, _ := strconv.ParseUint(string(m[2]), 10, 64)
		result[string(m[1])] = v
	}
	if len(result) == 0 {
		return nil, false
	}
	return result, true
}

func loadTrafficTotals() persistedTraffic {
	d := persistedTraffic{Services: map[string]*serviceTraffic{}}
	if b, err := os.ReadFile(trafficStorePath); err == nil {
		_ = json.Unmarshal(b, &d)
	}
	if d.Services == nil {
		d.Services = map[string]*serviceTraffic{}
	}
	// Older builds could omit traffic or assign a shared CDN address to the
	// wrong service. Preserve the accurate overall total, but start the corrected
	// service ranking from a clean generation once.
	if d.ServiceSchema < serviceTrafficSchema {
		d.Services = map[string]*serviceTraffic{}
		d.ServiceSchema = serviceTrafficSchema
	}
	if d.Up+d.Down == 0 && d.Total > 0 {
		d.Down = d.Total
	}
	for _, s := range d.Services {
		if s == nil {
			continue
		}
		if s.Up+s.Down == 0 && s.Total > 0 {
			s.Down = s.Total
		}
	}
	return d
}

func saveTrafficTotals() {
	trafficState.Lock()
	trafficState.Data.UpdatedAt = time.Now()
	trafficState.Data.Total = trafficState.Data.Up + trafficState.Data.Down
	b, err := json.Marshal(trafficState.Data)
	trafficState.Unlock()
	if err != nil {
		return
	}
	_ = os.MkdirAll("/etc/opensocks", 0700)
	tmp := trafficStorePath + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil {
		_ = os.Rename(tmp, trafficStorePath)
	}
}

func delta(current, previous uint64) uint64 {
	if current >= previous {
		return current - previous
	}
	return current
}

func applyTrafficSample(current, previous map[string]uint64, dt float64) {
	trafficState.Lock()
	defer trafficState.Unlock()
	if len(previous) == 0 {
		return
	}
	du, dd := delta(current["proxy_up"], previous["proxy_up"]), delta(current["proxy_down"], previous["proxy_down"])
	trafficState.Data.Up += du
	trafficState.Data.Down += dd
	if dt > 0 {
		upNow, downNow := float64(du)/dt, float64(dd)/dt
		if upNow > 0 {
			trafficState.UpRate = upNow
		} else {
			trafficState.UpRate *= 0.6
		}
		if downNow > 0 {
			trafficState.DownRate = downNow
		} else {
			trafficState.DownRate *= 0.6
		}
	}
	for _, g := range currentServiceGroups() {
		s := trafficState.Data.Services[g.Name]
		if s == nil {
			s = &serviceTraffic{}
			trafficState.Data.Services[g.Name] = s
		}
		s.Up += delta(current["svc_"+g.Name+"_up"], previous["svc_"+g.Name+"_up"])
		s.Down += delta(current["svc_"+g.Name+"_down"], previous["svc_"+g.Name+"_down"])
		s.Total = s.Up + s.Down
	}
	s := trafficState.Data.Services["other_china"]
	if s == nil {
		s = &serviceTraffic{}
		trafficState.Data.Services["other_china"] = s
	}
	s.Up += delta(current["svc_other_china_up"], previous["svc_other_china_up"])
	s.Down += delta(current["svc_other_china_down"], previous["svc_other_china_down"])
	s.Total = s.Up + s.Down
}

func startTrafficSampler() {
	trafficState.Data = loadTrafficTotals()
	saveTrafficTotals()
	go func() {
		previous := map[string]uint64{}
		previousAt := time.Time{}
		// Keep one-second in-memory counters while limiting persistent flash
		// writes to four per hour plus graceful shutdown.
		saveTicker := time.NewTicker(15 * time.Minute)
		defer saveTicker.Stop()
		for {
			// nft on this 128 MB target can briefly consume several MiB. Avoid
			// launching it beside two encrypted benchmark paths; counters remain
			// in the kernel and are reconciled after the test completes.
			if currentSpeedJob().Running {
				time.Sleep(time.Second)
				continue
			}
			now := time.Now()
			current, ok := readNFTCounters()
			if ok {
				if !previousAt.IsZero() && len(previous) > 0 {
					applyTrafficSample(current, previous, now.Sub(previousAt).Seconds())
				}
				previous, previousAt = current, now
			} else {
				trafficState.Lock()
				trafficState.UpRate *= 0.6
				trafficState.DownRate *= 0.6
				trafficState.Unlock()
			}
			select {
			case <-saveTicker.C:
				saveTrafficTotals()
			default:
			}
			interval := 5 * time.Second
			if last := lastTrafficQueryUnix.Load(); last > 0 && time.Now().Unix()-last <= 10 {
				interval = time.Second
			}
			time.Sleep(interval)
		}
	}()
}

func trafficStats() map[string]any {
	lastTrafficQueryUnix.Store(time.Now().Unix())
	trafficState.Lock()
	defer trafficState.Unlock()
	d := trafficState.Data
	// JSON encoding happens after unlock, while the sampler mutates both
	// the map and the counters it points to.
	services := make(map[string]serviceTraffic, len(d.Services))
	for name, counters := range d.Services {
		if counters != nil {
			services[name] = *counters
		}
	}
	return map[string]any{"up_bytes": d.Up, "down_bytes": d.Down, "total_bytes": d.Up + d.Down, "up_bps": trafficState.UpRate, "down_bps": trafficState.DownRate, "total_bps": trafficState.UpRate + trafficState.DownRate, "services": services, "updated_at": d.UpdatedAt}
}

func trafficTotalsSnapshot() (uint64, uint64) {
	trafficState.Lock()
	defer trafficState.Unlock()
	return trafficState.Data.Up, trafficState.Data.Down
}
