package monitoringsdk

import "testing"

func TestMonitoringHTTPAdapterContractIsCompleteAndSourceOwned(t *testing.T) {
	contract := MonitoringHTTPAdapterContract()
	if contract.ContractVersion != MonitoringHTTPAdapterContractVersion || contract.Owner != "monitoring" || contract.Name == "" {
		t.Fatalf("incomplete Monitoring HTTP contract: %#v", contract)
	}
	if len(contract.Routes) != 3 {
		t.Fatalf("Monitoring HTTP routes=%d", len(contract.Routes))
	}
	for index, expected := range []struct {
		pattern, action, effect, idempotency string
	}{{"GET /monitoring/v2/snapshot", ActionMonitoringSnapshotRead, "read", "not_applicable"}, {"POST /monitoring/v2/trace-details/resolve", ActionMonitoringTraceDetailRead, "read", "not_applicable"}, {"POST /monitoring/v2/controls/execute", ActionMonitoringControlExecute, "write", "caller_key_required"}} {
		route := contract.Routes[index]
		if route.Pattern() != expected.pattern || route.Action.Key != expected.action || len(route.Action.Exposures) != 1 || route.Action.Exposures[0] != "ops" {
			t.Fatalf("Monitoring HTTP route=%#v", route)
		}
		if string(route.Action.EffectClass) != expected.effect || route.Action.IdempotencyDecision != expected.idempotency || route.Action.AuditClass == "" || route.Action.Permission == nil || route.Action.Permission.Key != route.Action.Key {
			t.Fatalf("incomplete Monitoring route policy: %#v", route)
		}
	}
	if contract.Routes[1].Action.RiskLevel != "high" || contract.Routes[1].Action.AuditEvent != "monitoring.trace_detail.viewed" {
		t.Fatalf("sensitive detail policy=%#v", contract.Routes[1].Action)
	}
	if contract.Routes[2].Action.RiskLevel != "high" || contract.Routes[2].Action.AuditEvent != "monitoring.control.executed" {
		t.Fatalf("control policy=%#v", contract.Routes[2].Action)
	}
}
