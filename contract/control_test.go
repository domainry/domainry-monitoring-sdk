package contract

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestControlContractAcceptsBoundedCommandAndReceipt(t *testing.T) {
	revision := int64(4)
	request := ControlRequest{
		ContractVersion: ControlContractVersion, Owner: "report", Control: "report.retry_snapshot",
		ResourceType: "report", ResourceID: "sales-summary", Reason: "Recover failed snapshot", Reference: "INC-42", ExpectedRevision: &revision,
	}
	principal := ControlPrincipal{WorkspaceID: "workspace-1", SubjectID: "operator-1", RoleKey: "operator", AuthorizationRevision: "revision-1", RequestID: strings.Repeat("a", 32)}
	receipt := ControlReceipt{
		ContractVersion: ControlContractVersion, Owner: request.Owner, Control: request.Control,
		ResourceType: request.ResourceType, ResourceID: request.ResourceID, OperationID: "operation-1",
		Outcome: "succeeded", ResourceState: "succeeded", Revision: &revision, ExecutedAt: time.Now().UTC(),
	}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := principal.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateControlIdempotencyKey("monitor-control-1"); err != nil {
		t.Fatal(err)
	}
	if err := receipt.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
}

func TestControlContractFailsClosed(t *testing.T) {
	base := ControlRequest{ContractVersion: ControlContractVersion, Owner: "report", Control: "report.retry_snapshot", ResourceType: "report", ResourceID: "sales", Reason: "Recover failed snapshot"}
	for _, mutate := range []func(*ControlRequest){
		func(value *ControlRequest) { value.Owner = "Report" },
		func(value *ControlRequest) { value.ResourceID = "" },
		func(value *ControlRequest) { value.Reason = " recover" },
		func(value *ControlRequest) { invalid := int64(-1); value.ExpectedRevision = &invalid },
	} {
		candidate := base
		mutate(&candidate)
		if err := candidate.Validate(); err == nil {
			t.Fatalf("invalid request accepted: %+v", candidate)
		}
	}
	if err := ValidateControlIdempotencyKey(""); err == nil {
		t.Fatal("empty idempotency key accepted")
	}
	secret := errors.New("database password")
	err := NewControlError(ControlErrorAuditUnavailable, secret)
	if err.Error() != "Monitoring control audit_unavailable" || ControlErrorCodeOf(err) != ControlErrorAuditUnavailable || !errors.Is(err, secret) {
		t.Fatalf("typed failure=%v", err)
	}
}
