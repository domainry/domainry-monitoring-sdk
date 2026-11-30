package targethttp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

type targetHost struct{}

func (targetHost) Identity() contract.Identity {
	return contract.Identity{ServiceName: "domainry-identity", ServiceVersion: "test"}
}

func (targetHost) Providers() []modulehost.Provider { return []modulehost.Provider{} }

func (targetHost) ResolveTraceDetail(_ context.Context, request contract.TraceDetailRequest, _ contract.TraceDetailPrincipal) (contract.TraceDetail, error) {
	payload := json.RawMessage(`{"status":"completed"}`)
	digest := sha256.Sum256(payload)
	return contract.TraceDetail{
		ContractVersion: contract.TraceDetailContractVersion, Owner: request.Owner, OwnerExecutionID: request.OwnerExecutionID,
		ContentReference: request.ContentReference, SpanKind: request.SpanKind, Title: "Evaluation attempt", Redacted: true, RetrievedAt: time.Now().UTC(),
		Sections: []contract.TraceDetailSection{{Key: "outcome", Label: "Outcome", MediaType: contract.TraceDetailMediaTypeJSON, Content: payload, PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(payload))}},
	}, nil
}

func TestTargetHTTPExposesAuthenticatedV2DescriptorAndSnapshot(t *testing.T) {
	handler, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Host: targetHost{}, Token: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	handler.Routes().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, monitoringsdk.InternalSnapshotPath, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	descriptor := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, monitoringsdk.InternalDescriptorPath, nil)
	request.Header.Set("Authorization", "Bearer secret")
	handler.Routes().ServeHTTP(descriptor, request)
	if descriptor.Code != http.StatusOK || !strings.Contains(descriptor.Body.String(), monitoringsdk.ProtocolVersionV2) || !strings.Contains(descriptor.Body.String(), `"mode":"saas"`) {
		t.Fatalf("descriptor status=%d body=%s", descriptor.Code, descriptor.Body.String())
	}

	snapshot := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, monitoringsdk.InternalSnapshotPath, nil)
	request.Header.Set("Authorization", "Bearer secret")
	handler.Routes().ServeHTTP(snapshot, request)
	if snapshot.Code != http.StatusOK || !strings.Contains(snapshot.Body.String(), contract.Version) || !strings.Contains(snapshot.Body.String(), `"runtime_id":"identity"`) {
		t.Fatalf("snapshot status=%d body=%s", snapshot.Code, snapshot.Body.String())
	}
}

func TestTargetHTTPResolvesServiceAuthenticatedTraceDetail(t *testing.T) {
	handler, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "evaluation"}, Host: targetHost{}, Token: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	attempt := 1
	detailRequest := contract.TraceDetailRequest{
		ContractVersion: contract.TraceDetailContractVersion, Owner: "evaluation", OwnerExecutionID: "evaluationattempt_" + strings.Repeat("a", 64),
		ContentReference: "evaluation_attempt:" + strings.Repeat("b", 64), SpanKind: "evaluation", OperationKey: "evaluation.attempt", Attempt: &attempt,
	}
	payload, _ := json.Marshal(monitoringsdk.TraceDetailEnvelope{Request: detailRequest, Principal: contract.TraceDetailPrincipal{WorkspaceID: "workspace", SubjectID: "operator", RequestID: strings.Repeat("1", 32)}})
	request := httptest.NewRequest(http.MethodPost, monitoringsdk.InternalTraceDetailPath, bytes.NewReader(payload))
	request.Header.Set("Authorization", "Bearer secret")
	response := httptest.NewRecorder()
	handler.Routes().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var detail contract.TraceDetail
	if err = json.Unmarshal(response.Body.Bytes(), &detail); err != nil || detail.ValidateFor(detailRequest) != nil {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
}

func TestTargetHTTPRejectsIncompleteConfiguration(t *testing.T) {
	if _, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Host: targetHost{}}); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Token: "secret"}); err == nil {
		t.Fatal("nil host accepted")
	}
}
