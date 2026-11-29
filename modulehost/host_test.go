package modulehost

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/domainry/domainry-monitoring-sdk/contract"
)

func TestCollectSnapshotSortsOwnersAndIsolatesFailures(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	healthy := newTestProvider("audit", "healthy")
	failing := newTestProvider("scheduler", "error")
	snapshot, err := CollectSnapshotAt(t.Context(), "runtime-1", testHost{providers: []Provider{failing, healthy}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Owners) != 2 || snapshot.Owners[0].Descriptor.Owner != "audit" || snapshot.Owners[1].Descriptor.Owner != "scheduler" {
		t.Fatalf("owners are not deterministic: %#v", snapshot.Owners)
	}
	if snapshot.Owners[1].Status != contract.OwnerStatusUnknown || len(snapshot.Errors) != 1 || snapshot.Errors[0].Code != "owner_observation_failed" {
		t.Fatalf("owner failure was not isolated: %#v", snapshot)
	}
}

func TestCollectSnapshotConvertsPanicsAndInvalidPayloadsToCodes(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	snapshot, err := CollectSnapshotAt(t.Context(), "runtime-1", testHost{providers: []Provider{
		newTestProvider("audit", "panic"), newTestProvider("scheduler", "invalid"),
	}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Errors) != 2 || snapshot.Errors[0].Code != "owner_observation_panic" || snapshot.Errors[1].Code != "owner_observation_invalid" {
		t.Fatalf("collection errors=%#v", snapshot.Errors)
	}
}

func TestCollectSnapshotRejectsDuplicateOwnerRegistration(t *testing.T) {
	provider := newTestProvider("audit", "healthy")
	_, err := CollectSnapshotAt(t.Context(), "runtime-1", testHost{providers: []Provider{provider, provider}}, time.Now())
	if err == nil {
		t.Fatal("duplicate owner registration accepted")
	}
}

type testHost struct{ providers []Provider }

func (testHost) Identity() contract.Identity {
	return contract.Identity{ServiceName: "domainry-runtime"}
}
func (host testHost) Providers() []Provider { return host.providers }

type testProvider struct {
	descriptor contract.OwnerDescriptor
	behavior   string
}

func newTestProvider(owner, behavior string) testProvider {
	return testProvider{
		descriptor: contract.SealOwnerDescriptor(contract.OwnerDescriptor{
			Owner: owner, Module: owner, Service: "domainry-runtime", Topology: "module", FreshnessSeconds: 60,
		}),
		behavior: behavior,
	}
}

func (provider testProvider) Descriptor() contract.OwnerDescriptor { return provider.descriptor }

func (provider testProvider) Observe(context.Context) (contract.OwnerObservation, error) {
	switch provider.behavior {
	case "error":
		return contract.OwnerObservation{}, errors.New("sensitive database detail")
	case "panic":
		panic("sensitive panic detail")
	case "invalid":
		return contract.OwnerObservation{Descriptor: provider.descriptor, ObservedAt: time.Now(), Status: "broken"}, nil
	default:
		return contract.OwnerObservation{Descriptor: provider.descriptor, ObservedAt: time.Now(), Status: contract.OwnerStatusHealthy}, nil
	}
}
