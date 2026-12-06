package main

import (
	"context"
	"net"
	"sync"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

const sdEndpointIPv4 = "45.8.146.108"

type sdPlan struct {
	dur       time.Duration
	perDomain map[string][]string // verified addresses per domain; empty means the probe failed
}

func sdFixture(ids ...string) (*Runtime, *Snapshot) {
	now := time.Now()
	upstreams := map[string]*UpstreamRuntime{}
	for _, id := range ids {
		host := id + ".example.test"
		upstreams[id] = &UpstreamRuntime{
			cfg:       Upstream{ID: id, URL: "https://" + host + "/dns-query"},
			bootstrap: &bootstrapResolver{host: host, ips: []string{sdEndpointIPv4}, refreshed: now, refreshFor: time.Hour, selectedIP: sdEndpointIPv4, selectedTil: now.Add(time.Hour), lastProbe: []DoHIPProbeStatus{{IP: sdEndpointIPv4, Result: "ok", Source: "dns"}}},
		}
	}
	snapshot := &Snapshot{activeDoHGeneration: 3, upstreams: upstreams, groups: map[string]Group{"default": {Checks: []Check{
		{Domain: "gemini.google.com", Required: true},
		{Domain: "notebook.google.com", Required: true},
		{Domain: "claude.ai"},
	}}}}
	snapshot.cfg.SmartDNSEnabled = true
	snapshot.cfg.Cache = CacheConfig{Enabled: true, MaxTTL: 300, StaleTTL: 60, MaxEntries: 100, MaxBytes: 1 << 20}
	runtime := &Runtime{activeDoHSelector: activedoh.NewSelector(activedoh.DefaultPolicy()), cache: map[string]cacheItem{}}
	runtime.snapshot.Store(snapshot)
	return runtime, snapshot
}

func sdProbe(plans map[string]sdPlan, mu *sync.Mutex) func(context.Context, activeDoHProbeJob, time.Time) activedoh.ProbeResult {
	return func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		mu.Lock()
		plan := plans[job.serverID]
		mu.Unlock()
		result := activedoh.ProbeResult{ServerID: job.serverID, Domain: job.domain, Required: job.check.Required, CheckedAt: now, Duration: plan.dur}
		addresses := plan.perDomain[job.domain]
		if len(addresses) == 0 {
			result.Error = "simulated probe failure"
			return result
		}
		result.Success = true
		result.DNSOK = true
		result.HTTPChecked = true
		result.HTTPOK = true
		result.HTTPStatus = 200
		for _, address := range addresses {
			result.Addresses = append(result.Addresses, address)
			result.AddressLatencies = append(result.AddressLatencies, plan.dur)
		}
		return result
	}
}

func sdAnswer(runtime *Runtime, snapshot *Snapshot) (int, string) {
	response := runtime.activeDoHDNSResponse(makeDNSQuery("chatgpt.com", 1), snapshot)
	if dnsRCode(response) != 0 || dnsAnswerCount(response) == 0 {
		return dnsRCode(response), "-"
	}
	return 0, net.IP(response[len(response)-4:]).String()
}

func sdGreen(address string) sdPlan {
	return sdPlan{dur: 50 * time.Millisecond, perDomain: map[string][]string{
		"gemini.google.com": {address}, "notebook.google.com": {address}, "claude.ai": {address}}}
}
