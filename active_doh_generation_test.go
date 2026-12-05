package main

import "testing"

func TestActiveDoHGenerationChangesWithChecksAndProbePlan(t *testing.T) {
	base := Config{
		Groups: []Group{{
			ID: "default",
			Checks: []Check{{
				Domain: "check.example", Required: true, QTypes: []uint16{1, 28},
			}},
		}},
	}
	first, err := buildSnapshot(base, nil)
	if err != nil {
		t.Fatal(err)
	}

	changedCheck := base
	changedCheck.Groups = append([]Group(nil), base.Groups...)
	changedCheck.Groups[0].Checks = append([]Check(nil), base.Groups[0].Checks...)
	changedCheck.Groups[0].Checks[0].Domain = "other-check.example"
	second, err := buildSnapshot(changedCheck, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.activeDoHGeneration == second.activeDoHGeneration {
		t.Fatal("changing the checked domain must invalidate the ActiveDoH generation")
	}

	changedQTypes := base
	changedQTypes.Groups = append([]Group(nil), base.Groups...)
	changedQTypes.Groups[0].Checks = append([]Check(nil), base.Groups[0].Checks...)
	changedQTypes.Groups[0].Checks[0].QTypes = []uint16{1}
	third, err := buildSnapshot(changedQTypes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.activeDoHGeneration == third.activeDoHGeneration {
		t.Fatal("changing Check.QTypes must invalidate the ActiveDoH generation")
	}

	changedPlan := base
	changedPlan.SmartDNSEnabled = true
	fourth, err := buildSnapshot(changedPlan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.activeDoHGeneration == fourth.activeDoHGeneration {
		t.Fatal("changing SmartDNS probe-plan input must invalidate the ActiveDoH generation")
	}
}

func TestActiveDoHConfigMatchesRejectsSnapshotWithStaleChecks(t *testing.T) {
	config := Config{Groups: []Group{{ID: "default", Checks: []Check{{Domain: "old.example", Required: true}}}}}
	oldSnapshot, err := buildSnapshot(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	config.Groups[0].Checks[0].Domain = "new.example"
	currentSnapshot, err := buildSnapshot(config, nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{}
	runtime.snapshot.Store(currentSnapshot)
	if runtime.activeDoHConfigMatches(oldSnapshot) {
		t.Fatal("a completed cycle from the old Checks generation must be rejected")
	}
}
