package contract

import (
	"testing"
	"time"
)

func TestOwnerDescriptorSealAndTamperDetection(t *testing.T) {
	descriptor := testDescriptor("runtime", []string{"workers", "database"})
	if descriptor.CapacityKeys[0] != "database" || descriptor.SchemaHash == "" {
		t.Fatalf("descriptor was not canonicalized: %#v", descriptor)
	}
	if err := descriptor.Validate(); err != nil {
		t.Fatal(err)
	}
	descriptor.FreshnessSeconds++
	if err := descriptor.Validate(); err == nil {
		t.Fatal("tampered descriptor passed schema validation")
	}
}

func TestCapacityNormalizationMakesLimitsAndTrendExplicit(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	descriptor := testDescriptor("scheduler", []string{"workers"})
	observation := OwnerObservation{
		Descriptor: descriptor,
		ObservedAt: now,
		Status:     OwnerStatusDegraded,
		Capacities: []CapacityObservation{{
			Key: "workers", Owner: "scheduler", ResourceKind: "concurrency", ThresholdProfile: "default",
			Meta: AvailableMeta(now, "scheduler", "workers", 60), Current: Number(80), ConfiguredLimit: Number(100),
			Reserved: Number(10), ArrivalRate: Number(5), CompletionRate: Number(3), Backlog: Number(20),
			WaitCountTotal: Number(4), WaitDurationTotal: Number(.5), State: CapacityStateWarning,
		}},
	}.Normalize()
	capacity := observation.Capacities[0]
	assertNumber(t, "effective limit", capacity.EffectiveLimit, 90)
	assertNumber(t, "headroom", capacity.Headroom, 10)
	assertNumber(t, "net growth", capacity.NetGrowthRate, 2)
	assertNumber(t, "exhaustion ETA", capacity.ExhaustionETASeconds, 5)
	assertNumber(t, "wait count", capacity.WaitCountTotal, 4)
	assertNumber(t, "wait duration", capacity.WaitDurationTotal, .5)
	if err := observation.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownCapacityCannotMasqueradeAsZero(t *testing.T) {
	observation := CapacityObservation{
		Key: "workers", Owner: "scheduler", ResourceKind: "concurrency", ThresholdProfile: "default",
		Meta: UnknownMeta("scheduler", "workers", "collection_failed"), Current: Number(0), State: CapacityStateUnknown,
	}
	if err := observation.Validate(); err == nil {
		t.Fatal("unknown capacity with a numeric zero was accepted")
	}
}

func TestDescriptorOnlyUnknownOwnerIsValidCollectionFailure(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	descriptor := testDescriptor("scheduler", []string{"workers"})
	envelope := ObservationEnvelope{
		ContractVersion: Version,
		ObservedAt:      now,
		RuntimeID:       "runtime-1",
		Identity:        Identity{ServiceName: "domainry-runtime"},
		Owners:          []OwnerObservation{{Descriptor: descriptor, ObservedAt: now, Status: OwnerStatusUnknown}},
		Errors:          []CollectionError{{Owner: "scheduler", Code: "owner_observation_failed"}},
	}
	if err := envelope.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestControlLabelRejectsUnboundedOrControlText(t *testing.T) {
	valid := ControlDescriptor{Key: "scheduler.retry", Label: "Retry failed Scheduler work", Effect: "write", Risk: "high", Permission: "scheduler.operations.retry"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	invalid := valid
	invalid.Label = "Retry\nprivate payload"
	if err := invalid.Validate(); err == nil {
		t.Fatal("control label with control text was accepted")
	}
	invalid.Label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := invalid.Validate(); err == nil {
		t.Fatal("oversized control label was accepted")
	}
}

func testDescriptor(owner string, capacityKeys []string) OwnerDescriptor {
	return SealOwnerDescriptor(OwnerDescriptor{
		Owner: owner, Module: owner, Service: "domainry-runtime", Topology: "module", FreshnessSeconds: 60,
		CapacityKeys: capacityKeys,
	})
}

func assertNumber(t *testing.T, name string, actual *float64, expected float64) {
	t.Helper()
	if actual == nil || *actual != expected {
		t.Fatalf("%s=%v want=%v", name, actual, expected)
	}
}
