package modulehost

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
)

// Provider is implemented by every Runtime or Domainry module that owns
// operational facts. Monitoring collects those facts without reaching into an
// owner's database, scheduler, queue, or private implementation.
type Provider interface {
	Descriptor() contract.OwnerDescriptor
	Observe(context.Context) (contract.OwnerObservation, error)
}

// TraceDetailResolver is an optional source-owned port implemented only by an
// Owner that can map a safe span selector back to its authoritative state.
// It must enforce the supplied workspace boundary and return redacted,
// bounded content. Monitoring never reads an Owner's private store directly.
type TraceDetailResolver interface {
	ResolveTraceDetail(context.Context, contract.TraceDetailRequest, contract.TraceDetailPrincipal) (contract.TraceDetail, error)
}

// ControlExecutor is an optional source-owned recovery port. The Owner must
// validate its exact target and invoke its existing business application
// service; implementations must never mutate an Owner database directly.
type ControlExecutor interface {
	ExecuteControl(context.Context, contract.ControlRequest, contract.ControlPrincipal, string) (contract.ControlReceipt, error)
}

// ControlVerifier is implemented by the same source Owner's observation
// provider. It reads authoritative state after execution; Runtime may call it
// again on an idempotent replay without repeating the mutation.
type ControlVerifier interface {
	VerifyControl(context.Context, contract.ControlRequest, contract.ControlPrincipal, string, contract.ControlReceipt) (contract.ControlVerification, error)
}

// Host is the complete target-side provider registry. Runtime owns the
// registry; the Monitoring SDK owns deterministic collection and isolation.
type Host interface {
	Identity() contract.Identity
	Providers() []Provider
}

// TraceDetailHost is required by a Monitoring module that exposes the
// sensitive detail route. Keeping it separate from Host prevents the public
// metrics target from acquiring a sensitive-content capability.
type TraceDetailHost interface {
	ResolveTraceDetail(context.Context, contract.TraceDetailRequest, contract.TraceDetailPrincipal) (contract.TraceDetail, error)
}

// ControlHost is kept separate from the observation Host so a public metrics
// target cannot accidentally acquire a mutation capability.
type ControlHost interface {
	ExecuteControl(context.Context, contract.ControlRequest, contract.ControlPrincipal, string) (contract.ControlReceipt, error)
}

// CollectSnapshot collects one target snapshot using the current UTC clock.
func CollectSnapshot(ctx context.Context, runtimeID string, host Host) (contract.ObservationEnvelope, error) {
	return CollectSnapshotAt(ctx, runtimeID, host, time.Now().UTC())
}

// CollectSnapshotAt is the deterministic collector used by target handlers
// and tests. A broken owner becomes unknown; it cannot erase healthy owners.
func CollectSnapshotAt(ctx context.Context, runtimeID string, host Host, observedAt time.Time) (contract.ObservationEnvelope, error) {
	if err := (monitoringsdk.ApplicationRef{RuntimeID: runtimeID}).Validate(); err != nil {
		return contract.ObservationEnvelope{}, err
	}
	if host == nil {
		return contract.ObservationEnvelope{}, fmt.Errorf("Monitoring host is required")
	}
	identity := host.Identity()
	if err := identity.Validate(); err != nil {
		return contract.ObservationEnvelope{}, err
	}
	if observedAt.IsZero() {
		return contract.ObservationEnvelope{}, fmt.Errorf("Monitoring observed_at is required")
	}
	observedAt = observedAt.UTC()

	type registeredProvider struct {
		descriptor contract.OwnerDescriptor
		provider   Provider
	}
	providers := host.Providers()
	registered := make([]registeredProvider, 0, len(providers))
	owners := make(map[string]struct{}, len(providers))
	for _, provider := range providers {
		if provider == nil {
			return contract.ObservationEnvelope{}, fmt.Errorf("Monitoring provider is required")
		}
		descriptor := provider.Descriptor()
		if err := descriptor.Validate(); err != nil {
			return contract.ObservationEnvelope{}, fmt.Errorf("Monitoring provider descriptor: %w", err)
		}
		if _, duplicated := owners[descriptor.Owner]; duplicated {
			return contract.ObservationEnvelope{}, fmt.Errorf("Monitoring owner %q is duplicated", descriptor.Owner)
		}
		owners[descriptor.Owner] = struct{}{}
		registered = append(registered, registeredProvider{descriptor: descriptor, provider: provider})
	}
	slices.SortFunc(registered, func(left, right registeredProvider) int {
		return strings.Compare(left.descriptor.Owner, right.descriptor.Owner)
	})

	envelope := contract.ObservationEnvelope{
		ContractVersion: contract.Version,
		ObservedAt:      observedAt,
		RuntimeID:       runtimeID,
		Identity:        identity,
		Owners:          make([]contract.OwnerObservation, 0, len(registered)),
		Errors:          make([]contract.CollectionError, 0),
	}
	for _, registeredProvider := range registered {
		observation, code := observe(ctx, registeredProvider.provider, registeredProvider.descriptor, observedAt)
		if err := ctx.Err(); err != nil {
			return contract.ObservationEnvelope{}, err
		}
		if code != "" {
			envelope.Errors = append(envelope.Errors, contract.CollectionError{Owner: registeredProvider.descriptor.Owner, Code: code})
		}
		envelope.Owners = append(envelope.Owners, observation)
	}
	if err := envelope.Validate(); err != nil {
		return contract.ObservationEnvelope{}, fmt.Errorf("validate Monitoring snapshot: %w", err)
	}
	return envelope, nil
}

func observe(ctx context.Context, provider Provider, descriptor contract.OwnerDescriptor, observedAt time.Time) (observation contract.OwnerObservation, code string) {
	defer func() {
		if recover() != nil {
			observation = unknownObservation(descriptor, observedAt)
			code = "owner_observation_panic"
		}
	}()

	observed, err := provider.Observe(ctx)
	if err != nil {
		return unknownObservation(descriptor, observedAt), "owner_observation_failed"
	}
	observed = observed.Normalize()
	if observed.Descriptor.Owner != descriptor.Owner || observed.Descriptor.SchemaHash != descriptor.SchemaHash {
		return unknownObservation(descriptor, observedAt), "owner_descriptor_mismatch"
	}
	if err := observed.Validate(); err != nil {
		return unknownObservation(descriptor, observedAt), "owner_observation_invalid"
	}
	return observed, ""
}

func unknownObservation(descriptor contract.OwnerDescriptor, observedAt time.Time) contract.OwnerObservation {
	return contract.OwnerObservation{Descriptor: descriptor, ObservedAt: observedAt, Status: contract.OwnerStatusUnknown}
}
