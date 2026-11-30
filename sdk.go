// Package monitoringsdk defines deployment-neutral Runtime monitoring contracts.
package monitoringsdk

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/domainry/domainry-monitoring-sdk/contract"
)

type DeploymentMode string

const (
	DeploymentModeModule    DeploymentMode = "module"
	DeploymentModeSaaS      DeploymentMode = "saas"
	ProtocolVersionV2                      = "domainry-monitoring-protocol-v2"
	CapabilitySnapshot                     = "snapshot"
	CapabilityControl                      = "control"
	CapabilityTraceDetail                  = "trace_detail"
	InternalDescriptorPath                 = "/internal/monitoring/v2/descriptor"
	InternalSnapshotPath                   = "/internal/monitoring/v2/snapshot"
	InternalTraceDetailPath                = "/internal/monitoring/v2/trace-details/resolve"
	InternalControlPath                    = "/internal/monitoring/v2/controls/execute"
)

// TraceDetailEnvelope is the service-authenticated handoff from the Runtime
// authorization/Audit boundary to a standalone source Owner. The target trusts
// only the Runtime credential; browser credentials never cross this boundary.
type TraceDetailEnvelope struct {
	Request   contract.TraceDetailRequest   `json:"request"`
	Principal contract.TraceDetailPrincipal `json:"principal"`
}

func (envelope TraceDetailEnvelope) Validate() error {
	if err := envelope.Request.Validate(); err != nil {
		return err
	}
	return envelope.Principal.Validate()
}

// ControlEnvelope is the service-authenticated handoff to a standalone
// source Owner. It carries no browser credential or raw AccessBundle.
type ControlEnvelope struct {
	Request        contract.ControlRequest   `json:"request"`
	Principal      contract.ControlPrincipal `json:"principal"`
	IdempotencyKey string                    `json:"idempotency_key"`
}

func (envelope ControlEnvelope) Validate() error {
	if err := envelope.Request.Validate(); err != nil {
		return err
	}
	if err := envelope.Principal.Validate(); err != nil {
		return err
	}
	return contract.ValidateControlIdempotencyKey(envelope.IdempotencyKey)
}

type ApplicationRef struct {
	RuntimeID string `json:"runtime_id"`
}

func (r ApplicationRef) Validate() error {
	if !stableIdentity(r.RuntimeID) {
		return fmt.Errorf("monitoring runtime identity is required")
	}
	return nil
}

type Descriptor struct {
	ProtocolVersion string         `json:"protocol_version"`
	Mode            DeploymentMode `json:"mode"`
	Capabilities    []string       `json:"capabilities"`
}

func (d Descriptor) Validate() error {
	if d.ProtocolVersion != ProtocolVersionV2 {
		return fmt.Errorf("unsupported Monitoring protocol %q", d.ProtocolVersion)
	}
	if d.Mode != DeploymentModeModule && d.Mode != DeploymentModeSaaS {
		return fmt.Errorf("invalid Monitoring deployment mode %q", d.Mode)
	}
	if !slices.IsSorted(d.Capabilities) || !slices.Contains(d.Capabilities, CapabilitySnapshot) {
		return fmt.Errorf("Monitoring capabilities must be sorted and include %q", CapabilitySnapshot)
	}
	for index, capability := range d.Capabilities {
		if !stableIdentity(capability) || (index > 0 && capability == d.Capabilities[index-1]) {
			return fmt.Errorf("invalid or duplicated Monitoring capability %q", capability)
		}
	}
	return nil
}

type Factory interface {
	Open(context.Context, ApplicationRef) (Binding, error)
}

// Binding exposes a typed, owner-produced snapshot. Monitoring backends pull
// this snapshot through a protected target endpoint; business processes never
// push arbitrary metric maps to the Monitoring service.
type Binding interface {
	Descriptor() Descriptor
	Snapshot(context.Context) (contract.ObservationEnvelope, error)
	ResolveTraceDetail(context.Context, contract.TraceDetailRequest, contract.TraceDetailPrincipal) (contract.TraceDetail, error)
	ExecuteControl(context.Context, contract.ControlRequest, contract.ControlPrincipal, string) (contract.ControlReceipt, error)
	Close(context.Context) error
}

func stableIdentity(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	for _, current := range value {
		if (current >= 'a' && current <= 'z') || (current >= '0' && current <= '9') || current == '_' || current == '-' || current == '.' {
			continue
		}
		return false
	}
	return value[0] >= 'a' && value[0] <= 'z'
}
