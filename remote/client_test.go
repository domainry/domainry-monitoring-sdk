package remote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/requestcontext"
	"github.com/domainry/domainry-foundation/telemetry"
	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	apitrace "go.opentelemetry.io/otel/trace"
)

func TestClientPullsDescriptorAndSnapshotWithOneTraceIdentity(t *testing.T) {
	provider := sdktrace.NewTracerProvider()
	previousProvider := otel.GetTracerProvider()
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(context.Background())
		otel.SetTracerProvider(previousProvider)
	})

	type observedRequest struct{ path, authorization, traceparent, correlationID, requestID string }
	observed := make(chan observedRequest, 2)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		observed <- observedRequest{
			path: request.URL.Path, authorization: request.Header.Get("Authorization"), traceparent: request.Header.Get("traceparent"),
			correlationID: request.Header.Get("X-Correlation-ID"), requestID: request.Header.Get(telemetry.RequestIDHeader),
		}
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case DescriptorPath:
			_ = json.NewEncoder(response).Encode(monitoringsdk.Descriptor{ProtocolVersion: monitoringsdk.ProtocolVersionV2, Mode: monitoringsdk.DeploymentModeSaaS, Capabilities: []string{monitoringsdk.CapabilitySnapshot}})
		case SnapshotPath:
			_ = json.NewEncoder(response).Encode(contract.ObservationEnvelope{ContractVersion: contract.Version, ObservedAt: now, RuntimeID: "runtime-1", Identity: contract.Identity{ServiceName: "domainry-runtime"}, Owners: []contract.OwnerObservation{}, Errors: []contract.CollectionError{}})
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(Config{Endpoint: server.URL, Token: "secret", Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	traceID, _ := apitrace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	spanID, _ := apitrace.SpanIDFromHex("00f067aa0ba902b7")
	ctx := apitrace.ContextWithSpanContext(t.Context(), apitrace.NewSpanContext(apitrace.SpanContextConfig{TraceID: traceID, SpanID: spanID, TraceFlags: apitrace.FlagsSampled}))
	ctx = requestcontext.WithRequestID(ctx, "runtime-request")
	if _, err := client.Descriptor(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		request := <-observed
		if request.authorization != "Bearer secret" || (request.path != DescriptorPath && request.path != SnapshotPath) {
			t.Fatalf("request=%#v", request)
		}
		if len(request.traceparent) != 55 || request.traceparent[3:35] != traceID.String() {
			t.Fatalf("traceparent=%q", request.traceparent)
		}
		if request.correlationID != "" || request.requestID != traceID.String() {
			t.Fatalf("correlation=%q request_id=%q", request.correlationID, request.requestID)
		}
	}
}

func TestClientResolvesTraceDetailWithoutForwardingBrowserCredential(t *testing.T) {
	attempt := 2
	detailRequest := contract.TraceDetailRequest{
		ContractVersion: contract.TraceDetailContractVersion, Owner: "evaluation", OwnerExecutionID: "evaluationattempt_" + strings.Repeat("a", 64),
		ContentReference: "evaluation_attempt:" + strings.Repeat("b", 64), SpanKind: "evaluation", OperationKey: "evaluation.attempt", Attempt: &attempt,
	}
	principal := contract.TraceDetailPrincipal{WorkspaceID: "workspace", SubjectID: "operator", RequestID: strings.Repeat("1", 32)}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != TraceDetailPath || request.Header.Get("Authorization") != "Bearer service-secret" || request.Header.Get("Cookie") != "" {
			t.Fatalf("request path=%q headers=%v", request.URL.Path, request.Header)
		}
		var envelope monitoringsdk.TraceDetailEnvelope
		if err := json.NewDecoder(request.Body).Decode(&envelope); err != nil || envelope.Request.OwnerExecutionID != detailRequest.OwnerExecutionID || envelope.Principal != principal {
			t.Fatalf("envelope=%+v err=%v", envelope, err)
		}
		payload := json.RawMessage(`{"status":"completed"}`)
		digest := sha256.Sum256(payload)
		_ = json.NewEncoder(response).Encode(contract.TraceDetail{
			ContractVersion: contract.TraceDetailContractVersion, Owner: detailRequest.Owner, OwnerExecutionID: detailRequest.OwnerExecutionID,
			ContentReference: detailRequest.ContentReference, SpanKind: detailRequest.SpanKind, Title: "Evaluation attempt", Redacted: true, RetrievedAt: time.Now().UTC(),
			Sections: []contract.TraceDetailSection{{Key: "outcome", Label: "Outcome", MediaType: contract.TraceDetailMediaTypeJSON, Content: payload, PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(payload))}},
		})
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(Config{Endpoint: server.URL, Token: "service-secret", Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	detail, err := client.ResolveTraceDetail(t.Context(), detailRequest, principal)
	if err != nil || detail.ValidateFor(detailRequest) != nil {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
}

func TestClientExecutesControlWithoutForwardingBrowserCredential(t *testing.T) {
	controlRequest := contract.ControlRequest{ContractVersion: contract.ControlContractVersion, Owner: "report", Control: "report.retry_snapshot", ResourceType: "report", ResourceID: "sales", Reason: "Recover failed snapshot"}
	principal := contract.ControlPrincipal{WorkspaceID: "workspace", SubjectID: "operator", RequestID: strings.Repeat("1", 32)}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != ControlPath || request.Header.Get("Authorization") != "Bearer service-secret" || request.Header.Get("Cookie") != "" {
			t.Fatalf("request path=%q headers=%v", request.URL.Path, request.Header)
		}
		var envelope monitoringsdk.ControlEnvelope
		if err := json.NewDecoder(request.Body).Decode(&envelope); err != nil || envelope.Request != controlRequest || envelope.Principal != principal || envelope.IdempotencyKey != "control-1" {
			t.Fatalf("envelope=%+v err=%v", envelope, err)
		}
		_ = json.NewEncoder(response).Encode(contract.ControlReceipt{ContractVersion: contract.ControlContractVersion, Owner: controlRequest.Owner, Control: controlRequest.Control, ResourceType: controlRequest.ResourceType, ResourceID: controlRequest.ResourceID, OperationID: "operation-1", Outcome: "succeeded", ResourceState: "succeeded", ExecutedAt: time.Now().UTC(), Verification: &contract.ControlVerification{Status: contract.ControlVerificationVerified, ResourceState: "succeeded", QueueKey: "report.snapshot_recovery", QueueState: contract.ControlQueueConverged, ObservedAt: time.Now().UTC()}})
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(Config{Endpoint: server.URL, Token: "service-secret", Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.ExecuteControl(t.Context(), controlRequest, principal, "control-1")
	if err != nil || receipt.ValidateFor(controlRequest) != nil {
		t.Fatalf("receipt=%+v err=%v", receipt, err)
	}
}

func TestClientRejectsHTTPFailureWithoutCopyingResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte("secret-provider-body"))
	}))
	t.Cleanup(server.Close)
	client, err := NewClient(Config{Endpoint: server.URL, Token: "secret", Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Descriptor(t.Context())
	if err == nil || !strings.Contains(err.Error(), "status 503") || strings.Contains(err.Error(), "secret-provider-body") {
		t.Fatalf("error=%v", err)
	}
}

func TestClientRejectsOversizedOrUnknownJSON(t *testing.T) {
	for name, payload := range map[string]string{
		"oversized": strings.Repeat("x", 65),
		"unknown":   `{"protocol_version":"domainry-monitoring-protocol-v2","mode":"saas","capabilities":["snapshot"],"secret":"not-accepted"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				_, _ = response.Write([]byte(payload))
			}))
			t.Cleanup(server.Close)
			limit := int64(1024)
			if name == "oversized" {
				limit = 64
			}
			client, err := NewClient(Config{Endpoint: server.URL, Token: "secret", Client: server.Client(), MaxResponseBytes: limit})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Descriptor(t.Context()); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}

func TestClientConfigurationRequiresProtectedHTTPSTarget(t *testing.T) {
	for _, config := range []Config{{Endpoint: "http://runtime.local"}, {Endpoint: "file:///tmp/runtime", Token: "secret"}, {Endpoint: "http://user:pass@runtime.local", Token: "secret"}} {
		if _, err := NewClient(config); err == nil {
			t.Fatalf("invalid config accepted: %#v", config)
		}
	}
}
