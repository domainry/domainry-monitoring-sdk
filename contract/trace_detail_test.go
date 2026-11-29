package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTraceDetailContractAcceptsBoundedOwnerRedactedContent(t *testing.T) {
	attempt, step := 2, 4
	request := TraceDetailRequest{
		ContractVersion: TraceDetailContractVersion, Owner: "agent", OwnerExecutionID: "run_01",
		ContentReference: "model_attempt:4:2", SpanKind: "model", OperationKey: "agent.conversation.model",
		Attempt: &attempt, Step: &step,
	}
	content := json.RawMessage(`{"messages":[{"role":"user","content":"[redacted]"}]}`)
	digest := sha256.Sum256(content)
	detail := TraceDetail{
		ContractVersion: TraceDetailContractVersion, Owner: "agent", OwnerExecutionID: request.OwnerExecutionID,
		ContentReference: request.ContentReference, SpanKind: request.SpanKind, Title: "Model attempt",
		Sections: []TraceDetailSection{{
			Key: "input", Label: "Input", MediaType: TraceDetailMediaTypeJSON, Content: content,
			PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(content)), RedactionLabels: []string{"credential"},
		}},
		Redacted: true, RetrievedAt: time.Now().UTC(),
	}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (TraceDetailPrincipal{WorkspaceID: "workspace-1", SubjectID: "user-1", RequestID: strings.Repeat("a", 32)}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := detail.ValidateFor(request); err != nil {
		t.Fatal(err)
	}
}

func TestTraceDetailContractFailsClosed(t *testing.T) {
	request := TraceDetailRequest{ContractVersion: TraceDetailContractVersion, Owner: "agent", OwnerExecutionID: "run-1", SpanKind: "model", OperationKey: "agent.model"}
	content := json.RawMessage(`"secret"`)
	digest := sha256.Sum256(content)
	base := TraceDetail{
		ContractVersion: TraceDetailContractVersion, Owner: request.Owner, OwnerExecutionID: request.OwnerExecutionID,
		SpanKind: request.SpanKind, Title: "Model", Redacted: true, RetrievedAt: time.Now().UTC(),
		Sections: []TraceDetailSection{{Key: "output", Label: "Output", MediaType: TraceDetailMediaTypeText, Content: content, PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(content))}},
	}
	for _, mutate := range []func(*TraceDetail){
		func(value *TraceDetail) { value.Owner = "knowledge" },
		func(value *TraceDetail) { value.Redacted = false },
		func(value *TraceDetail) { value.Sections[0].PayloadSHA256 = strings.Repeat("0", 64) },
		func(value *TraceDetail) { value.Sections[0].Content = json.RawMessage(`{"broken"`) },
	} {
		candidate := base
		candidate.Sections = append([]TraceDetailSection(nil), base.Sections...)
		mutate(&candidate)
		if err := candidate.ValidateFor(request); err == nil {
			t.Fatalf("invalid detail accepted: %+v", candidate)
		}
	}
	if err := (TraceDetailRequest{ContractVersion: TraceDetailContractVersion, Owner: "agent", SpanKind: "model", OperationKey: "agent.model"}).Validate(); err == nil {
		t.Fatal("selector without authoritative reference accepted")
	}
	secret := errors.New("database password")
	err := NewTraceDetailError(TraceDetailErrorAuditUnavailable, secret)
	if err.Error() != "Monitoring trace detail audit_unavailable" || TraceDetailErrorCodeOf(err) != TraceDetailErrorAuditUnavailable || !errors.Is(err, secret) {
		t.Fatalf("typed failure=%v", err)
	}
}
