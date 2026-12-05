package main

import (
	"testing"

)

func TestActiveDoHCacheKeySeparatesSmartDNSResults(t *testing.T) {
	query := makeDNSQuery("chatgpt.com", 1)
	raw := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: false}})
	selected := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: true}})
	if raw == selected {
		t.Fatal("raw and SmartDNS cache namespaces must differ")
	}
}

func TestSmartDNSActiveAddressIsIndependentOfClientQNAME(t *testing.T) {
	for _, domain := range []string{"google.com", "chatgpt.com", "claude.ai"} {
		query := makeDNSQuery(domain, 1)
		_, _, questionEnd, err := parseQuestion(query)
		if err != nil {
			t.Fatal(err)
		}
		response := smartDNSAddressDNSResponse(query, questionEnd, 1, "1.1.1.1")
		ips, err := parseActiveDoHAddressRecords(response, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 1 || ips[0] != "1.1.1.1" {
			t.Fatalf("%s received %v, want the same active server IP 1.1.1.1", domain, ips)
		}
	}
}

