package main

import (
	"reflect"
	"testing"
)

func TestNormalizeSmartHostsSourceMode(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", smartHostsSourceModeMultiSource},
		{" MULTI-SOURCE ", smartHostsSourceModeMultiSource},
		{"RussiaFancyLists", smartHostsSourceModeRussiaFancy},
	}
	for _, tc := range cases {
		if got := normalizeSmartHostsSourceMode(tc.input); got != tc.want {
			t.Errorf("normalizeSmartHostsSourceMode(%q)=%q want %q", tc.input, got, tc.want)
		}
	}
	if validSmartHostsSourceMode("unknown") {
		t.Fatal("unknown source mode must be rejected")
	}
}

func TestSmartHostsBuilderSourceModes(t *testing.T) {
	multi := smartHostsBuilderSources(smartHostsSourceModeMultiSource)
	if len(multi) != 8 {
		t.Fatalf("multi-source mode has %d inputs, want 8", len(multi))
	}
	russia := smartHostsBuilderSources(smartHostsSourceModeRussiaFancy)
	if len(russia) != 1 || russia[0].Repository != "Noktomezo/RussiaFancyLists" || russia[0].Path != "lists/hosts/smart.hosts" {
		t.Fatalf("unexpected RussiaFancyLists source: %+v", russia)
	}
}

func TestParseSmartHostsImportedDomainsFromHostsAndDomainLists(t *testing.T) {
	hosts := []byte("\ufeff# comment\n127.0.0.1 localhost\n217.60.179.6 Example.COM www.example.com\n# inline\n*.wild.example +.apex.example\n0.0.0.0 tracking.example\n")
	got, err := parseSmartHostsImportedDomains(hosts, "hosts")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"apex.example", "example.com", "wild.example", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains=%v want %v", got, want)
	}

	list, err := parseSmartHostsImportedDomains([]byte("# domains\nOne.Example\n two.example.\n*.three.example\n"), "domains")
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"one.example", "three.example", "two.example"}
	if !reflect.DeepEqual(list, want) {
		t.Fatalf("domain list=%v want %v", list, want)
	}
}

func TestParseSmartHostsImportedDomainsFromImmalwareJSON(t *testing.T) {
	data := []byte(`[
		{"section":"OpenAI","domains":["chatgpt.com","auth.openai.com"]},
		{"section":"Google","domains":"aistudio.google.com"},
		{"section":"Ignored","domains":[]}
	]`)
	got, err := parseSmartHostsImportedDomains(data, "json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aistudio.google.com", "auth.openai.com", "chatgpt.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains=%v want %v", got, want)
	}
}

func TestSmartHostsBuilderFingerprintTracksSourceCommits(t *testing.T) {
	specs := smartHostsBuilderSources(smartHostsSourceModeMultiSource)
	first := map[string]string{"dartraiden-hosts": "abc", "astracat-base-hosts": "def"}
	second := map[string]string{"dartraiden-hosts": "abc", "astracat-base-hosts": "ghi"}
	if smartHostsBuilderFingerprint(specs, first) == smartHostsBuilderFingerprint(specs, second) {
		t.Fatal("changing a source commit must change the build fingerprint")
	}
	same := map[string]string{"astracat-base-hosts": "def", "dartraiden-hosts": "abc"}
	if smartHostsBuilderFingerprint(specs, first) != smartHostsBuilderFingerprint(specs, same) {
		t.Fatal("the same source commits must produce a stable fingerprint")
	}
}
