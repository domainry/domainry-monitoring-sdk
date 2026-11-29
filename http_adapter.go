package monitoringsdk

import actioncontract "github.com/domainry/domainry-foundation/action"

const MonitoringHTTPAdapterContractVersion = "domainry-monitoring-http-adapter-v2"
const ActionMonitoringSnapshotRead = "monitoring.snapshot.read"

type HTTPRouteContract struct {
	Action actioncontract.ActionDefinition `json:"action"`
}

func (route HTTPRouteContract) Pattern() string {
	if route.Action.HTTP == nil {
		return ""
	}
	return route.Action.HTTP.Method + " " + route.Action.HTTP.RouteTemplate
}

type HTTPAdapterContract struct {
	ContractVersion string              `json:"contract_version"`
	Owner           string              `json:"owner"`
	Name            string              `json:"name"`
	Routes          []HTTPRouteContract `json:"routes"`
}

// MonitoringHTTPAdapterContract is the deployment-neutral product HTTP
// contract implemented by the embedded Monitoring module. Runtime mounts the
// route while Control Plane and Agents may discover it without importing the
// Monitoring implementation.
func MonitoringHTTPAdapterContract() HTTPAdapterContract {
	return HTTPAdapterContract{
		ContractVersion: MonitoringHTTPAdapterContractVersion,
		Owner:           "monitoring",
		Name:            "operations_snapshot",
		Routes: []HTTPRouteContract{{
			Action: actioncontract.ActionDefinition{
				Key: ActionMonitoringSnapshotRead, Owner: "module:monitoring", SourceKind: "module_http", CapabilityKey: "monitoring.snapshot", CapabilityLabel: "Monitoring snapshot",
				OperationKey: "read", OperationLabel: "Read monitoring snapshot", Label: "Read monitoring snapshot", Exposures: []actioncontract.Exposure{actioncontract.ExposureOps},
				Authorization: actioncontract.Authorization{Strategy: actioncontract.AuthorizationAuthenticated},
				HTTP:          &actioncontract.HTTPBinding{Method: "GET", RouteTemplate: "/monitoring/v2/snapshot"},
				Permission: &actioncontract.PermissionDefinition{
					Key: ActionMonitoringSnapshotRead, Owner: "module:monitoring", ModuleKey: "monitoring", GroupKey: "monitoring.snapshot",
					ResourceKey: "monitoring.snapshot", OperationKey: "read", Label: "Read monitoring snapshot", Category: "Monitoring",
					GrantMode: actioncontract.PermissionGrantInternal, ScopeKind: actioncontract.PermissionScopeNone, DefaultLocale: "en",
					I18n: actioncontract.PermissionLocalizedText{
						"en":    {ModuleLabel: "Monitoring", GroupLabel: "Runtime observations", ResourceLabel: "Monitoring snapshot", OperationLabel: "View", Label: "View monitoring snapshot", Description: "Allows viewing typed Runtime and Module observations."},
						"zh-CN": {ModuleLabel: "监控", GroupLabel: "运行观测", ResourceLabel: "监控快照", OperationLabel: "查看", Label: "查看监控快照", Description: "允许查看 Runtime 与 Module 的类型化观测快照。"},
					},
					LifecycleStatus: actioncontract.LifecycleActive,
				},
				EffectClass: actioncontract.EffectRead, RiskLevel: actioncontract.RiskLow, IdempotencyDecision: "not_applicable", AuditClass: "monitoring_owner_read", LifecycleStatus: actioncontract.LifecycleActive,
			},
		}},
	}
}
