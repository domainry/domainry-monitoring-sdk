package openmetrics

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/domainry/domainry-monitoring-sdk/contract"
)

func TestWriteSnapshotExportsKnownFactsAndPreservesUnknowns(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	descriptor := contract.SealOwnerDescriptor(contract.OwnerDescriptor{
		Owner: "agent", Module: "agent", Service: "domainry-agent", Topology: "module", FreshnessSeconds: 30,
		CapacityKeys: []string{"agent.model_budget", "agent.workspace_queue"}, QueueKeys: []string{"agent.task"},
		DependencyKeys: []string{"agent.model"}, SLOKeys: []string{"agent.task_completion"}, ControlKeys: []string{"agent.retry"},
	})
	observation := contract.OwnerObservation{
		Descriptor: descriptor, ObservedAt: now, Status: contract.OwnerStatusDegraded,
		Capacities: []contract.CapacityObservation{
			{Key: "agent.model_budget", Owner: "agent", ResourceKind: "budget", Meta: contract.UnknownMeta("work_ledger", "ratio", "budget_unknown"), State: contract.CapacityStateUnknown, ThresholdProfile: "budget"},
			{Key: "agent.workspace_queue", Owner: "agent", ResourceKind: "queue", Meta: contract.AvailableMeta(now, "admission", "runs", 0), Current: contract.Number(7), ConfiguredLimit: contract.Number(10), WaitCountTotal: contract.Number(3), WaitDurationTotal: contract.Number(.25), State: contract.CapacityStateWarning, ThresholdProfile: "capacity"},
		},
		Queues:       []contract.QueueObservation{{Key: "agent.task", Owner: "agent", Meta: contract.AvailableMeta(now, "task_store", "tasks", 300), Depth: contract.Number(7), OldestAgeSeconds: contract.Number(480), ArrivalRate: contract.Number(.2), CompletionRate: contract.Number(.1), State: contract.QueueStateNotConverging}},
		Dependencies: []contract.DependencyObservation{{Key: "agent.model", Owner: "agent", Kind: "model", Required: true, Meta: contract.AvailableMeta(now, "runtime", "state", 0), State: contract.DependencyAvailable}},
		SLOInputs:    []contract.SLOInput{{Key: "agent.task_completion", Owner: "agent", Meta: contract.AvailableMeta(now, "task_store", "events", 300), Objective: contract.Number(.99), Total: contract.Number(10), Good: contract.Number(9), Bad: contract.Number(1)}},
		Controls:     []contract.ControlDescriptor{{Key: "agent.retry", Label: "Retry Agent task", Effect: "write", Risk: "high", Permission: "agent.operations.retry"}},
	}
	observation = observation.Normalize()
	snapshot := contract.ObservationEnvelope{ContractVersion: contract.Version, ObservedAt: now, RuntimeID: "runtime-a", Identity: contract.Identity{ServiceName: "domainry-runtime"}, Owners: []contract.OwnerObservation{observation}, Errors: []contract.CollectionError{}}
	var output bytes.Buffer
	if err := WriteSnapshot(&output, snapshot); err != nil {
		t.Fatal(err)
	}
	metrics := output.String()
	for _, expected := range []string{
		`domainry_owner_status{owner="agent",module="agent",topology="module"} 1`,
		`domainry_owner_signal_availability{owner="agent",kind="capacity",key="model_budget",availability="unknown"} 1`,
		`domainry_owner_capacity_current{owner="agent",key="workspace_queue",unit="runs"} 7`,
		`domainry_owner_capacity_limit{owner="agent",key="workspace_queue",unit="runs"} 10`,
		`domainry_owner_capacity_utilization_ratio{owner="agent",key="workspace_queue"} 0.7`,
		`domainry_owner_capacity_wait_total{owner="agent",key="workspace_queue"} 3`,
		`domainry_owner_capacity_wait_duration_seconds_total{owner="agent",key="workspace_queue"} 0.25`,
		`domainry_owner_queue_oldest_age_seconds{owner="agent",key="task"} 480`,
		`domainry_owner_dependency_state{owner="agent",kind="model",key="model",required="true",state="available"} 1`,
		`domainry_owner_slo_bad{owner="agent",key="task_completion"} 1`,
		`domainry_owner_control_info{owner="agent",module="agent",key="retry",effect="write",risk="high",permission="agent.operations.retry",label="Retry Agent task"} 1`,
	} {
		if !strings.Contains(metrics, expected) {
			t.Fatalf("missing %q:\n%s", expected, metrics)
		}
	}
	if strings.Contains(metrics, `domainry_owner_capacity_current{owner="agent",key="model_budget"`) || strings.Contains(metrics, "runtime-a") {
		t.Fatalf("unknown capacity or runtime identifier leaked into metrics:\n%s", metrics)
	}
}
