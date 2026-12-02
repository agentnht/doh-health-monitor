package main

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

const (
	// A CDN may return a different subset of its addresses for each domain, so
	// the sets verified for two required domains can be disjoint even though
	// every address works for both. The cross-probe verifies the missing
	// (domain, address) pairs instead of relying on a lucky intersection.
	smartDNSCrossProbeMaxIPs   = 8
	smartDNSCrossProbeMaxPairs = 48
)

// smartDNSCommonIPRequirement is the single definition of "usable global
// address" shared by the selector gate, the cross-probe and the address picker.
func smartDNSCommonIPRequirement(snapshot *Snapshot) activedoh.CommonIPRequirement {
	return activedoh.CommonIPRequirement{
		Enabled:   true,
		AllowIPv6: snapshot != nil && snapshot.cfg.IPv6Enabled,
		Usable:    isPublicDoHIP,
	}
}

type smartDNSCrossProbePair struct {
	resultIndex int
	domain      string
	ip          string
	check       Check
}

// crossProbeRequiredIPs verifies addresses against required domains whose own
// DNS answers did not contain them. It only runs for servers where every
// required check passed individually but no address passed all of them, and it
// never changes results of servers that already have a common address.
func (r *Runtime) crossProbeRequiredIPs(ctx context.Context, checks map[string]Check, results []activedoh.ProbeResult, serverIDs []string, req activedoh.CommonIPRequirement) []activedoh.ProbeResult {
	// Build each candidate's work independently first. The global probe budget
	// is allocated round-robin below so early server IDs cannot consume all
	// slots and prevent later candidates from ever being cross-verified.
	var pairsByServer [][]smartDNSCrossProbePair
	for _, serverID := range serverIDs {
		common, required, failed := activedoh.CommonRequiredAddresses(results, serverID, req)
		if failed || required < 2 || len(common) > 0 {
			continue
		}
		var serverPairs []smartDNSCrossProbePair
		union := make(map[string]struct{})
		var ordered []string
		for _, result := range results {
			if result.ServerID != serverID || !result.Required || !result.Success {
				continue
			}
			for _, raw := range result.Addresses {
				ip := net.ParseIP(raw)
				if ip == nil || (ip.To4() == nil && !req.AllowIPv6) || (req.Usable != nil && !req.Usable(ip)) {
					continue
				}
				if _, seen := union[ip.String()]; !seen {
					union[ip.String()] = struct{}{}
					ordered = append(ordered, ip.String())
				}
			}
		}
		sort.SliceStable(ordered, func(i, j int) bool {
			return net.ParseIP(ordered[i]).To4() != nil && net.ParseIP(ordered[j]).To4() == nil
		})
		if len(ordered) > smartDNSCrossProbeMaxIPs {
			ordered = ordered[:smartDNSCrossProbeMaxIPs]
		}
		for _, ip := range ordered {
			for index, result := range results {
				if len(serverPairs) >= smartDNSCrossProbeMaxPairs {
					break
				}
				if result.ServerID != serverID || !result.Required || !result.Success {
					continue
				}
				if containsString(result.Addresses, ip) {
					continue
				}
				serverPairs = append(serverPairs, smartDNSCrossProbePair{resultIndex: index, domain: result.Domain, ip: ip, check: checks[result.Domain]})
			}
		}
		if len(serverPairs) > 0 {
			pairsByServer = append(pairsByServer, serverPairs)
		}
	}
	var pairs []smartDNSCrossProbePair
	for round := 0; len(pairs) < smartDNSCrossProbeMaxPairs; round++ {
		added := false
		for _, serverPairs := range pairsByServer {
			if round >= len(serverPairs) {
				continue
			}
			pairs = append(pairs, serverPairs[round])
			added = true
			if len(pairs) == smartDNSCrossProbeMaxPairs {
				break
			}
		}
		if !added {
			break
		}
	}
	if len(pairs) == 0 {
		return results
	}

	type verified struct {
		pair    smartDNSCrossProbePair
		latency time.Duration
	}
	var (
		mu       sync.Mutex
		accepted []verified
		wg       sync.WaitGroup
		slots    = make(chan struct{}, activeDoHProbeWorkers)
	)
	for _, pair := range pairs {
		pair.check.Domain = pair.domain
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return results
		}
		wg.Add(1)
		go func(pair smartDNSCrossProbePair) {
			defer wg.Done()
			defer func() { <-slots }()
			probeCtx, cancel := context.WithTimeout(ctx, activeDoHProbeTimeout)
			latency, err := r.verifyActiveDoHIP(probeCtx, pair.check, pair.domain, pair.ip)
			cancel()
			if err == nil {
				mu.Lock()
				accepted = append(accepted, verified{pair: pair, latency: latency})
				mu.Unlock()
			}
		}(pair)
	}
	wg.Wait()

	// Merge deterministically; the original slice is not shared with workers.
	sort.Slice(accepted, func(i, j int) bool {
		a, b := accepted[i].pair, accepted[j].pair
		if a.resultIndex != b.resultIndex {
			return a.resultIndex < b.resultIndex
		}
		return a.ip < b.ip
	})
	merged := append([]activedoh.ProbeResult(nil), results...)
	for _, item := range accepted {
		result := merged[item.pair.resultIndex]
		result.Addresses = append(append([]string(nil), result.Addresses...), item.pair.ip)
		result.AddressLatencies = append(append([]time.Duration(nil), result.AddressLatencies...), item.latency)
		merged[item.pair.resultIndex] = result
	}
	logLine("INFO", "SMARTDNS cross-probe verified %d of %d (domain, address) pairs", len(accepted), len(pairs))
	return merged
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
