package monitoringsdk

import "testing"

func TestMonitoringHTTPAdapterContractIsCompleteAndSourceOwned(t *testing.T) {
	contract := MonitoringHTTPAdapterContract()
	if contract.ContractVersion != MonitoringHTTPAdapterContractVersion || contract.Owner != "monitoring" || contract.Name == "" {
		t.Fatalf("incomplete Monitoring HTTP contract: %#v", contract)
	}
	if len(contract.Routes) != 2 {
		t.Fatalf("Monitoring HTTP routes=%d", len(contract.Routes))
	}
	for index, expected := range []struct{ pattern, action string }{{"GET /monitoring/v2/snapshot", ActionMonitoringSnapshotRead}, {"POST /monitoring/v2/trace-details/resolve", ActionMonitoringTraceDetailRead}} {
		route := contract.Routes[index]
		if route.Pattern() != expected.pattern || route.Action.Key != expected.action || len(route.Action.Exposures) != 1 || route.Action.Exposures[0] != "ops" {
			t.Fatalf("Monitoring HTTP route=%#v", route)
		}
		if route.Action.EffectClass != "read" || route.Action.IdempotencyDecision != "not_applicable" || route.Action.AuditClass == "" || route.Action.Permission == nil || route.Action.Permission.Key != route.Action.Key {
			t.Fatalf("incomplete Monitoring route policy: %#v", route)
		}
	}
	if contract.Routes[1].Action.RiskLevel != "high" || contract.Routes[1].Action.AuditEvent != "monitoring.trace_detail.viewed" {
		t.Fatalf("sensitive detail policy=%#v", contract.Routes[1].Action)
	}
}
