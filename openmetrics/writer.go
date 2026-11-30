// Package openmetrics exports the typed Monitoring observation contract as a
// bounded, owner-agnostic Prometheus/OpenMetrics text snapshot.
package openmetrics

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

// WriteHost collects every registered source-owned provider once and writes
// the resulting generic metrics. It intentionally does not write an EOF
// marker because the process-level metrics endpoint owns response framing.
func WriteHost(ctx context.Context, writer io.Writer, runtimeID string, host modulehost.Host) error {
	snapshot, err := modulehost.CollectSnapshot(ctx, runtimeID, host)
	if err != nil {
		return err
	}
	return WriteSnapshot(writer, snapshot)
}

// WriteSnapshot writes only declared, known numeric values. Unknown facts stay
// absent and are represented by their bounded availability/state series; they
// never masquerade as zero capacity or zero backlog.
func WriteSnapshot(writer io.Writer, snapshot contract.ObservationEnvelope) error {
	if writer == nil {
		return fmt.Errorf("Monitoring metrics writer is required")
	}
	if err := snapshot.Validate(); err != nil {
		return err
	}
	var output bytes.Buffer
	writeHeaders(&output)
	for _, owner := range snapshot.Owners {
		writeOwner(&output, owner)
	}
	for _, problem := range snapshot.Errors {
		metric(&output, "domainry_owner_collection_error", labels{"owner": problem.Owner, "code": problem.Code}, 1)
	}
	_, err := writer.Write(output.Bytes())
	return err
}

type labels map[string]string

func writeHeaders(writer io.Writer) {
	for _, definition := range []struct{ name, help string }{
		{"domainry_owner_status", "Domainry owner status (healthy=0, degraded=1, unavailable=2, unknown=3)."},
		{"domainry_owner_signal_availability", "Availability of one source-owned signal."},
		{"domainry_owner_capacity_state", "Current bounded state of one source-owned capacity."},
		{"domainry_owner_capacity_current", "Current source-owned capacity usage."},
		{"domainry_owner_capacity_limit", "Source-owned configured capacity limit."},
		{"domainry_owner_capacity_effective_limit", "Source-owned effective capacity limit after reservations."},
		{"domainry_owner_capacity_reserved", "Source-owned reserved capacity."},
		{"domainry_owner_capacity_headroom", "Source-owned capacity headroom."},
		{"domainry_owner_capacity_utilization_ratio", "Source-owned capacity utilization ratio."},
		{"domainry_owner_capacity_arrival_rate", "Source-owned capacity arrivals per second."},
		{"domainry_owner_capacity_completion_rate", "Source-owned capacity completions per second."},
		{"domainry_owner_capacity_net_growth_rate", "Source-owned capacity net growth per second."},
		{"domainry_owner_capacity_backlog", "Source-owned capacity backlog."},
		{"domainry_owner_capacity_oldest_age_seconds", "Oldest source-owned capacity backlog age."},
		{"domainry_owner_capacity_drain_eta_seconds", "Estimated source-owned capacity drain time."},
		{"domainry_owner_capacity_exhaustion_eta_seconds", "Estimated source-owned capacity exhaustion time."},
		{"domainry_owner_queue_state", "Current bounded state of one source-owned queue."},
		{"domainry_owner_queue_depth", "Current source-owned queue depth."},
		{"domainry_owner_queue_oldest_age_seconds", "Oldest queued work age."},
		{"domainry_owner_queue_arrival_rate", "Source-owned queue arrivals per second."},
		{"domainry_owner_queue_completion_rate", "Source-owned queue completions per second."},
		{"domainry_owner_queue_drain_eta_seconds", "Estimated source-owned queue drain time."},
		{"domainry_owner_dependency_state", "Current bounded state of one source-owned dependency."},
		{"domainry_owner_dependency_latency_seconds", "Source-owned dependency latency."},
		{"domainry_owner_dependency_error_ratio", "Source-owned dependency error ratio."},
		{"domainry_owner_slo_objective", "Source-owned SLO objective ratio."},
		{"domainry_owner_slo_total", "Total source-owned SLO events in the current window."},
		{"domainry_owner_slo_good", "Good source-owned SLO events in the current window."},
		{"domainry_owner_slo_bad", "Bad source-owned SLO events in the current window."},
		{"domainry_owner_control_info", "Declared source-owned recovery control capability."},
		{"domainry_owner_collection_error", "Bounded source-owned observation collection failures."},
	} {
		_, _ = fmt.Fprintf(writer, "# HELP %s %s\n# TYPE %s gauge\n", definition.name, definition.help, definition.name)
	}
	for _, definition := range []struct{ name, help string }{
		{"domainry_owner_capacity_wait_total", "Cumulative source-owned capacity waits."},
		{"domainry_owner_capacity_wait_duration_seconds_total", "Cumulative time spent waiting for source-owned capacity."},
	} {
		_, _ = fmt.Fprintf(writer, "# HELP %s %s\n# TYPE %s counter\n", definition.name, definition.help, definition.name)
	}
}

func writeOwner(writer io.Writer, observation contract.OwnerObservation) {
	descriptor := observation.Descriptor
	status := map[contract.OwnerStatus]float64{
		contract.OwnerStatusHealthy: 0, contract.OwnerStatusDegraded: 1,
		contract.OwnerStatusUnavailable: 2, contract.OwnerStatusUnknown: 3,
	}[observation.Status]
	metric(writer, "domainry_owner_status", labels{"owner": descriptor.Owner, "module": descriptor.Module, "topology": descriptor.Topology}, status)

	for _, capacity := range observation.Capacities {
		key := signalKey(descriptor.Owner, capacity.Key)
		availability(writer, descriptor.Owner, "capacity", key, capacity.Meta.Availability)
		metric(writer, "domainry_owner_capacity_state", labels{"owner": descriptor.Owner, "key": key, "state": string(capacity.State)}, 1)
		unitLabels := labels{"owner": descriptor.Owner, "key": key, "unit": capacity.Meta.Unit}
		number(writer, "domainry_owner_capacity_current", unitLabels, capacity.Current)
		number(writer, "domainry_owner_capacity_limit", unitLabels, capacity.ConfiguredLimit)
		number(writer, "domainry_owner_capacity_effective_limit", unitLabels, capacity.EffectiveLimit)
		number(writer, "domainry_owner_capacity_reserved", unitLabels, capacity.Reserved)
		number(writer, "domainry_owner_capacity_headroom", unitLabels, capacity.Headroom)
		base := labels{"owner": descriptor.Owner, "key": key}
		number(writer, "domainry_owner_capacity_utilization_ratio", base, capacity.UtilizationRatio)
		number(writer, "domainry_owner_capacity_arrival_rate", base, capacity.ArrivalRate)
		number(writer, "domainry_owner_capacity_completion_rate", base, capacity.CompletionRate)
		number(writer, "domainry_owner_capacity_net_growth_rate", base, capacity.NetGrowthRate)
		number(writer, "domainry_owner_capacity_backlog", base, capacity.Backlog)
		number(writer, "domainry_owner_capacity_oldest_age_seconds", base, capacity.OldestAgeSeconds)
		number(writer, "domainry_owner_capacity_wait_total", base, capacity.WaitCountTotal)
		number(writer, "domainry_owner_capacity_wait_duration_seconds_total", base, capacity.WaitDurationTotal)
		number(writer, "domainry_owner_capacity_drain_eta_seconds", base, capacity.DrainETASeconds)
		number(writer, "domainry_owner_capacity_exhaustion_eta_seconds", base, capacity.ExhaustionETASeconds)
	}
	for _, queue := range observation.Queues {
		key := signalKey(descriptor.Owner, queue.Key)
		availability(writer, descriptor.Owner, "queue", key, queue.Meta.Availability)
		base := labels{"owner": descriptor.Owner, "key": key}
		metric(writer, "domainry_owner_queue_state", labels{"owner": descriptor.Owner, "key": key, "state": string(queue.State)}, 1)
		number(writer, "domainry_owner_queue_depth", base, queue.Depth)
		number(writer, "domainry_owner_queue_oldest_age_seconds", base, queue.OldestAgeSeconds)
		number(writer, "domainry_owner_queue_arrival_rate", base, queue.ArrivalRate)
		number(writer, "domainry_owner_queue_completion_rate", base, queue.CompletionRate)
		number(writer, "domainry_owner_queue_drain_eta_seconds", base, queue.DrainETASeconds)
	}
	for _, dependency := range observation.Dependencies {
		key := signalKey(descriptor.Owner, dependency.Key)
		availability(writer, descriptor.Owner, "dependency", key, dependency.Meta.Availability)
		base := labels{"owner": descriptor.Owner, "key": key}
		metric(writer, "domainry_owner_dependency_state", labels{"owner": descriptor.Owner, "key": key, "kind": dependency.Kind, "required": fmt.Sprint(dependency.Required), "state": string(dependency.State)}, 1)
		number(writer, "domainry_owner_dependency_latency_seconds", base, dependency.LatencySeconds)
		number(writer, "domainry_owner_dependency_error_ratio", base, dependency.ErrorRatio)
	}
	for _, slo := range observation.SLOInputs {
		key := signalKey(descriptor.Owner, slo.Key)
		availability(writer, descriptor.Owner, "slo", key, slo.Meta.Availability)
		base := labels{"owner": descriptor.Owner, "key": key}
		number(writer, "domainry_owner_slo_objective", base, slo.Objective)
		number(writer, "domainry_owner_slo_total", base, slo.Total)
		number(writer, "domainry_owner_slo_good", base, slo.Good)
		number(writer, "domainry_owner_slo_bad", base, slo.Bad)
	}
	for _, control := range observation.Controls {
		metric(writer, "domainry_owner_control_info", labels{
			"owner": descriptor.Owner, "module": descriptor.Module, "key": signalKey(descriptor.Owner, control.Key),
			"label": control.Label, "effect": control.Effect, "risk": control.Risk, "permission": control.Permission,
		}, 1)
	}
}

func availability(writer io.Writer, owner, kind, key string, value contract.Availability) {
	metric(writer, "domainry_owner_signal_availability", labels{"owner": owner, "kind": kind, "key": key, "availability": string(value)}, 1)
}

func signalKey(owner, key string) string { return strings.TrimPrefix(key, owner+".") }

func number(writer io.Writer, name string, dimensions labels, value *float64) {
	if value != nil {
		metric(writer, name, dimensions, *value)
	}
}

func metric(writer io.Writer, name string, dimensions labels, value float64) {
	order := []string{"owner", "module", "topology", "kind", "key", "unit", "required", "state", "availability", "effect", "risk", "permission", "label", "code"}
	_, _ = io.WriteString(writer, name)
	if len(dimensions) > 0 {
		_, _ = io.WriteString(writer, "{")
		first := true
		for _, key := range order {
			value, available := dimensions[key]
			if !available {
				continue
			}
			if !first {
				_, _ = io.WriteString(writer, ",")
			}
			first = false
			_, _ = fmt.Fprintf(writer, "%s=%q", key, value)
		}
		_, _ = io.WriteString(writer, "}")
	}
	_, _ = fmt.Fprintf(writer, " %g\n", value)
}
