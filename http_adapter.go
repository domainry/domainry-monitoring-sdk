package monitoringsdk

import actioncontract "github.com/domainry/domainry-foundation/action"

const MonitoringHTTPAdapterContractVersion = "domainry-monitoring-http-adapter-v2"
const ActionMonitoringSnapshotRead = "monitoring.snapshot.read"
const ActionMonitoringTraceDetailRead = "monitoring.trace_detail.read"
const ActionMonitoringControlExecute = "monitoring.control.execute"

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
		Name:            "operations_monitoring",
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
		}, {
			Action: actioncontract.ActionDefinition{
				Key: ActionMonitoringTraceDetailRead, Owner: "module:monitoring", SourceKind: "module_http", CapabilityKey: "monitoring.trace_detail", CapabilityLabel: "Monitoring trace detail",
				OperationKey: "read", OperationLabel: "Read sensitive trace detail", Label: "Read sensitive trace detail", Exposures: []actioncontract.Exposure{actioncontract.ExposureOps},
				Authorization: actioncontract.Authorization{Strategy: actioncontract.AuthorizationAuthenticated},
				HTTP:          &actioncontract.HTTPBinding{Method: "POST", RouteTemplate: "/monitoring/v2/trace-details/resolve"},
				Permission: &actioncontract.PermissionDefinition{
					Key: ActionMonitoringTraceDetailRead, Owner: "module:monitoring", ModuleKey: "monitoring", GroupKey: "monitoring.trace_detail",
					ResourceKey: "monitoring.trace_detail", OperationKey: "read", Label: "Read sensitive trace detail", Category: "Monitoring",
					GrantMode: actioncontract.PermissionGrantInternal, ScopeKind: actioncontract.PermissionScopeNone, DefaultLocale: "en",
					I18n: actioncontract.PermissionLocalizedText{
						"en":    {ModuleLabel: "Monitoring", GroupLabel: "Trace details", ResourceLabel: "Sensitive trace detail", OperationLabel: "View", Label: "View sensitive trace detail", Description: "Allows resolving Owner-authorized, redacted trace input and output. Every successful view is audited."},
						"zh-CN": {ModuleLabel: "监控", GroupLabel: "链路详情", ResourceLabel: "敏感链路详情", OperationLabel: "查看", Label: "查看敏感链路详情", Description: "允许解析 Owner 鉴权并脱敏后的链路输入输出；每次成功查看都会写入审计。"},
					},
					LifecycleStatus: actioncontract.LifecycleActive,
				},
				EffectClass: actioncontract.EffectRead, RiskLevel: actioncontract.RiskHigh, IdempotencyDecision: "not_applicable", AuditClass: "monitoring_sensitive_detail_read", AuditEvent: "monitoring.trace_detail.viewed", LifecycleStatus: actioncontract.LifecycleActive,
			},
		}, {
			Action: actioncontract.ActionDefinition{
				Key: ActionMonitoringControlExecute, Owner: "module:monitoring", SourceKind: "module_http", CapabilityKey: "monitoring.control", CapabilityLabel: "Monitoring recovery control",
				OperationKey: "execute", OperationLabel: "Execute recovery control", Label: "Execute recovery control", Exposures: []actioncontract.Exposure{actioncontract.ExposureOps},
				Authorization: actioncontract.Authorization{Strategy: actioncontract.AuthorizationAuthenticated},
				HTTP:          &actioncontract.HTTPBinding{Method: "POST", RouteTemplate: "/monitoring/v2/controls/execute"},
				Permission: &actioncontract.PermissionDefinition{
					Key: ActionMonitoringControlExecute, Owner: "module:monitoring", ModuleKey: "monitoring", GroupKey: "monitoring.control",
					ResourceKey: "monitoring.control", OperationKey: "execute", Label: "Execute recovery control", Category: "Monitoring",
					GrantMode: actioncontract.PermissionGrantInternal, ScopeKind: actioncontract.PermissionScopeNone, DefaultLocale: "en",
					I18n: actioncontract.PermissionLocalizedText{
						"en":    {ModuleLabel: "Monitoring", GroupLabel: "Recovery controls", ResourceLabel: "Recovery control", OperationLabel: "Execute", Label: "Execute recovery control", Description: "Allows executing an Owner-authorized, idempotent and audited recovery control."},
						"zh-CN": {ModuleLabel: "监控", GroupLabel: "恢复控制", ResourceLabel: "恢复控制", OperationLabel: "执行", Label: "执行恢复控制", Description: "允许执行由 Owner 鉴权、幂等并审计的恢复控制。"},
					},
					LifecycleStatus: actioncontract.LifecycleActive,
				},
				EffectClass: actioncontract.EffectWrite, RiskLevel: actioncontract.RiskHigh, IdempotencyDecision: "caller_key_required", AuditClass: "monitoring_recovery_control", AuditEvent: "monitoring.control.executed", LifecycleStatus: actioncontract.LifecycleActive,
			},
		}},
	}
}
