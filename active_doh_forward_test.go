package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)



func activeDoHResponseWithRCode(query []byte, rcode uint16) []byte {
	response := append([]byte(nil), query...)
	if len(response) < 12 {
		return response
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	flags |= 0x8080
	flags = (flags & 0xfff0) | (rcode & 0x000f)
	binary.BigEndian.PutUint16(response[2:4], flags)
	return response
}

func activeDoHCNAMEAddressResponse(query []byte, cnameTTL, addressTTL uint32) []byte {
	if len(query) < 12 {
		return nil
	}
	questionEnd, err := skipName(query, 12)
	if err != nil || questionEnd+4 > len(query) {
		return nil
	}
	target := []byte{6, 't', 'a', 'r', 'g', 'e', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	response := append([]byte(nil), query[:questionEnd+4]...)
	flags := binary.BigEndian.Uint16(response[2:4]) | 0x8080
	flags &^= 0x0200
	binary.BigEndian.PutUint16(response[2:4], flags)
	binary.BigEndian.PutUint16(response[6:8], 2)
	binary.BigEndian.PutUint16(response[8:10], 0)
	binary.BigEndian.PutUint16(response[10:12], 0)

	response = append(response, 0xc0, 0x0c, 0, 5, 0, 1)
	var ttl [4]byte
	binary.BigEndian.PutUint32(ttl[:], cnameTTL)
	response = append(response, ttl[:]...)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(target)))
	response = append(response, length[:]...)
	response = append(response, target...)

	response = append(response, target...)
	response = append(response, 0, 1, 0, 1)
	binary.BigEndian.PutUint32(ttl[:], addressTTL)
	response = append(response, ttl[:]...)
	binary.BigEndian.PutUint16(length[:], 4)
	response = append(response, length[:]...)
	response = append(response, 203, 0, 113, 10)
	return response
}

func TestSendActiveDoHForwardsOriginalQueryAndReturnsRealAnswer(t *testing.T) {
	query := activeDoHTestQueryForName("www.example.test", 1, true)
	var requestCount atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requestCount.Add(1)
		if req.Method != http.MethodPost {
			t.Errorf("method=%q, want POST", req.Method)
		}
		if req.URL.Path != "/dns-query" {
			t.Errorf("path=%q, want /dns-query", req.URL.Path)
		}
		if req.Header.Get("Content-Type") != "application/dns-message" ||
			req.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("unexpected DoH headers: %+v", req.Header)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !bytes.Equal(body, query) {
			t.Errorf("DoH query differs from original client packet")
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(activeDoHCNAMEAddressResponse(body, 120, 60))
	}))
	defer server.Close()

	candidate := activedoh.Candidate{
		ServerID: "selected", URL: server.URL + "/dns-query", Hostname: "127.0.0.1",
		IPv4: []string{"1.1.1.1"}, ResolvedAt: time.Now(),
	}
	response, err := sendActiveDoHWithClientFactory(
		context.Background(), candidate, query, 2*time.Second,
		func(ip, host string, timeout time.Duration) *http.Client {
			if ip != "1.1.1.1" || host != "127.0.0.1" || timeout != 2*time.Second {
				t.Errorf("client factory args ip=%q host=%q timeout=%s", ip, host, timeout)
			}
			return server.Client()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if requestCount.Load() != 1 {
		t.Fatalf("DoH request count=%d, want 1", requestCount.Load())
	}
	if dnsRCode(response) != 0 {
		t.Fatalf("DNS RCODE=%d, want NOERROR", dnsRCode(response))
	}
	answers, err := dnsRRsInSection(response, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(answers) != 2 || answers[0].typeCode != 5 || answers[1].typeCode != 1 {
		t.Fatalf("expected CNAME plus A answer, got %+v", answers)
	}
	if got := response[answers[1].rdata:answers[1].end]; len(got) != 4 || got[0] != 203 || got[1] != 0 || got[2] != 113 || got[3] != 10 {
		t.Fatalf("unexpected terminal A record: %v", got)
	}
}

func TestSendActiveDoHRetriesNextBootstrapIPOnHTTPFailure(t *testing.T) {
	query := makeDNSQuery("retry.example.test", 1)
	var requestCount atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if requestCount.Add(1) == 1 {
			http.Error(w, "temporary failure", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(testAResponse(query, 30))
	}))
	defer server.Close()

	candidate := activedoh.Candidate{
		ServerID: "selected", URL: server.URL + "/dns-query", Hostname: "127.0.0.1",
		IPv4: []string{"1.1.1.1", "8.8.8.8"}, ResolvedAt: time.Now(),
	}
	factoryCalls := 0
	response, err := sendActiveDoHWithClientFactory(
		context.Background(), candidate, query, 2*time.Second,
		func(ip, host string, timeout time.Duration) *http.Client {
			factoryCalls++
			return server.Client()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if requestCount.Load() != 2 || factoryCalls != 2 {
		t.Fatalf("requests=%d factory calls=%d, want 2 each", requestCount.Load(), factoryCalls)
	}
	if dnsRCode(response) != 0 || dnsAnswerCount(response) != 1 {
		t.Fatalf("unexpected retried DNS response: rcode=%d answers=%d", dnsRCode(response), dnsAnswerCount(response))
	}
}

func TestSendActiveDoHRejectsUnusableDNSAnswersAndTriesNextBootstrapIP(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rcode     uint16
		truncated bool
	}{
		{name: "SERVFAIL", rcode: 2},
		{name: "REFUSED", rcode: 5},
		{name: "truncated", truncated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := makeDNSQuery("quality.example.test", 1)
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var response []byte
				if requests.Add(1) == 1 {
					if tc.truncated {
						response = testAResponse(query, 30)
						response[2] |= 0x02
					} else {
						response = activeDoHResponseWithRCode(query, tc.rcode)
					}
				} else {
					response = testAResponse(query, 45)
				}
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(response)
			}))
			defer server.Close()

			candidate := activedoh.Candidate{
				ServerID: "selected", URL: server.URL + "/dns-query", Hostname: "127.0.0.1",
				IPv4: []string{"1.1.1.1", "8.8.8.8"}, ResolvedAt: time.Now(),
			}
			var qualityRejections atomic.Uint64
			response, err := sendActiveDoHWithClientFactoryAndMetrics(
				context.Background(), candidate, query, 2*time.Second,
				func(ip, host string, timeout time.Duration) *http.Client {
					return server.Client()
				},
				&activeDoHForwardMetrics{qualityRejections: &qualityRejections},
			)
			if err != nil {
				t.Fatal(err)
			}
			if qualityRejections.Load() != 1 {
				t.Fatalf("quality rejection count=%d, want 1", qualityRejections.Load())
			}
			if requests.Load() != 2 {
				t.Fatalf("request count=%d, want retry on second bootstrap IP", requests.Load())
			}
			if dnsRCode(response) != 0 || dnsAnswerCount(response) != 1 || dnsTruncated(response) {
				t.Fatalf("returned unusable response: rcode=%d answers=%d truncated=%t",
					dnsRCode(response), dnsAnswerCount(response), dnsTruncated(response))
			}
		})
	}
}

func TestSendActiveDoHDoesNotRetryNXDOMAIN(t *testing.T) {
	query := makeDNSQuery("missing.example.test", 1)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(activeDoHResponseWithRCode(query, 3))
	}))
	defer server.Close()

	candidate := activedoh.Candidate{
		ServerID: "selected", URL: server.URL + "/dns-query", Hostname: "127.0.0.1",
		IPv4: []string{"1.1.1.1", "8.8.8.8"}, ResolvedAt: time.Now(),
	}
	response, err := sendActiveDoHWithClientFactory(
		context.Background(), candidate, query, 2*time.Second,
		func(ip, host string, timeout time.Duration) *http.Client {
			return server.Client()
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || dnsRCode(response) != 3 {
		t.Fatalf("NXDOMAIN should be returned without retry: requests=%d rcode=%d", requests.Load(), dnsRCode(response))
	}
}

func TestSendActiveDoHHedgesSlowBootstrapAttempt(t *testing.T) {
	query := makeDNSQuery("hedge.example.test", 1)
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		attempt := requests.Add(1)
		delay := 2 * time.Second
		if attempt == 2 {
			delay = 500 * time.Millisecond
		} else if attempt >= 3 {
			delay = 200 * time.Millisecond
		}
		select {
		case <-req.Context().Done():
			return
		case <-time.After(delay):
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(testAResponse(query, 60))
	}))
	defer server.Close()

	candidate := activedoh.Candidate{
		ServerID: "selected", URL: server.URL + "/dns-query", Hostname: "127.0.0.1",
		IPv4: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"}, ResolvedAt: time.Now(),
	}
	started := time.Now()
	var extraAttempts, hedgeWins atomic.Uint64
	response, err := sendActiveDoHWithClientFactoryAndMetrics(
		context.Background(), candidate, query, 3*time.Second,
		func(ip, host string, timeout time.Duration) *http.Client {
			return server.Client()
		},
		&activeDoHForwardMetrics{extraAttempts: &extraAttempts, hedgeWins: &hedgeWins},
	)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("request count=%d, want two hedged attempts", requests.Load())
	}
	if extraAttempts.Load() != 1 || hedgeWins.Load() != 1 {
		t.Fatalf("extra attempts=%d hedge wins=%d, want 1/1", extraAttempts.Load(), hedgeWins.Load())
	}
	if elapsed >= 1500*time.Millisecond {
		t.Fatalf("hedged request took %s; expected second bootstrap IP to win before first timeout", elapsed)
	}
	if dnsRCode(response) != 0 || dnsAnswerCount(response) != 1 {
		t.Fatalf("unexpected DNS response: rcode=%d answers=%d", dnsRCode(response), dnsAnswerCount(response))
	}
}
