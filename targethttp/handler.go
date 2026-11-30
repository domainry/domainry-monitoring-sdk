// Package targethttp exposes the protected typed observation surface owned by
// one standalone Domainry service. Prometheus metrics remain on the
// Foundation processhost ops listener and are not forwarded through here.
package targethttp

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

const targetMutationRequestMaxBytes = 32 << 10

type Config struct {
	Application monitoringsdk.ApplicationRef
	Host        modulehost.Host
	Token       string
}

type Handler struct {
	runtimeID string
	host      modulehost.Host
	detail    modulehost.TraceDetailHost
	control   modulehost.ControlHost
	token     string
	mux       *http.ServeMux
}

func New(config Config) (*Handler, error) {
	if err := config.Application.Validate(); err != nil {
		return nil, err
	}
	if config.Host == nil {
		return nil, errors.New("Monitoring target host is required")
	}
	if err := config.Host.Identity().Validate(); err != nil {
		return nil, err
	}
	token := strings.TrimSpace(config.Token)
	if token == "" {
		return nil, errors.New("Monitoring target token is required")
	}
	handler := &Handler{runtimeID: config.Application.RuntimeID, host: config.Host, token: token, mux: http.NewServeMux()}
	if detail, ok := config.Host.(modulehost.TraceDetailHost); ok {
		handler.detail = detail
	}
	if control, ok := config.Host.(modulehost.ControlHost); ok {
		handler.control = control
	}
	handler.mux.HandleFunc("GET "+monitoringsdk.InternalDescriptorPath, handler.authorize(handler.descriptor))
	handler.mux.HandleFunc("GET "+monitoringsdk.InternalSnapshotPath, handler.authorize(handler.snapshot))
	if handler.detail != nil {
		handler.mux.HandleFunc("POST "+monitoringsdk.InternalTraceDetailPath, handler.authorize(handler.traceDetail))
	}
	if handler.control != nil {
		handler.mux.HandleFunc("POST "+monitoringsdk.InternalControlPath, handler.authorize(handler.executeControl))
	}
	return handler, nil
}

func (handler *Handler) Routes() http.Handler { return handler.mux }

func (handler *Handler) authorize(next http.HandlerFunc) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		expected := "Bearer " + handler.token
		presented := request.Header.Get("Authorization")
		if len(expected) != len(presented) || subtle.ConstantTimeCompare([]byte(expected), []byte(presented)) != 1 {
			writeError(response, http.StatusUnauthorized, "monitoring.target_unauthorized")
			return
		}
		next(response, request)
	}
}

func (handler *Handler) descriptor(response http.ResponseWriter, _ *http.Request) {
	capabilities := []string{monitoringsdk.CapabilitySnapshot}
	if handler.control != nil {
		capabilities = append([]string{monitoringsdk.CapabilityControl}, capabilities...)
	}
	if handler.detail != nil {
		capabilities = append(capabilities, monitoringsdk.CapabilityTraceDetail)
	}
	writeJSON(response, http.StatusOK, monitoringsdk.Descriptor{
		ProtocolVersion: monitoringsdk.ProtocolVersionV2,
		Mode:            monitoringsdk.DeploymentModeSaaS,
		Capabilities:    capabilities,
	})
}

func (handler *Handler) snapshot(response http.ResponseWriter, request *http.Request) {
	snapshot, err := modulehost.CollectSnapshot(request.Context(), handler.runtimeID, handler.host)
	if err != nil {
		writeError(response, http.StatusServiceUnavailable, "monitoring.snapshot_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, snapshot)
}

func (handler *Handler) traceDetail(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, targetMutationRequestMaxBytes)
	payload, err := io.ReadAll(request.Body)
	if err != nil || len(payload) == 0 {
		writeError(response, http.StatusBadRequest, "monitoring.trace_detail_invalid")
		return
	}
	var envelope monitoringsdk.TraceDetailEnvelope
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&envelope); err != nil || decoder.Decode(&struct{}{}) != io.EOF || envelope.Validate() != nil {
		writeError(response, http.StatusBadRequest, "monitoring.trace_detail_invalid")
		return
	}
	detail, err := handler.detail.ResolveTraceDetail(request.Context(), envelope.Request, envelope.Principal)
	if err != nil {
		status, code := traceDetailFailure(err)
		writeError(response, status, code)
		return
	}
	if err = detail.ValidateFor(envelope.Request); err != nil {
		writeError(response, http.StatusServiceUnavailable, "monitoring.trace_detail_unavailable")
		return
	}
	response.Header().Set("X-Content-Type-Options", "nosniff")
	writeJSON(response, http.StatusOK, detail)
}

func (handler *Handler) executeControl(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, targetMutationRequestMaxBytes)
	payload, err := io.ReadAll(request.Body)
	if err != nil || len(payload) == 0 {
		writeError(response, http.StatusBadRequest, "monitoring.control_invalid")
		return
	}
	var envelope monitoringsdk.ControlEnvelope
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&envelope); err != nil || decoder.Decode(&struct{}{}) != io.EOF || envelope.Validate() != nil {
		writeError(response, http.StatusBadRequest, "monitoring.control_invalid")
		return
	}
	receipt, err := handler.control.ExecuteControl(request.Context(), envelope.Request, envelope.Principal, envelope.IdempotencyKey)
	if err != nil {
		status, code := controlFailure(err)
		writeError(response, status, code)
		return
	}
	if err = receipt.ValidateFor(envelope.Request); err != nil {
		writeError(response, http.StatusServiceUnavailable, "monitoring.control_unavailable")
		return
	}
	response.Header().Set("X-Content-Type-Options", "nosniff")
	writeJSON(response, http.StatusOK, receipt)
}

func controlFailure(err error) (int, string) {
	switch contract.ControlErrorCodeOf(err) {
	case contract.ControlErrorInvalid:
		return http.StatusBadRequest, "monitoring.control_invalid"
	case contract.ControlErrorDenied:
		return http.StatusForbidden, "monitoring.control_denied"
	case contract.ControlErrorNotFound:
		return http.StatusNotFound, "monitoring.control_not_found"
	case contract.ControlErrorConflict, contract.ControlErrorInProgress:
		return http.StatusConflict, "monitoring.control_conflict"
	case contract.ControlErrorAuditUnavailable:
		return http.StatusServiceUnavailable, "monitoring.control_audit_unavailable"
	default:
		return http.StatusServiceUnavailable, "monitoring.control_unavailable"
	}
}

func traceDetailFailure(err error) (int, string) {
	switch contract.TraceDetailErrorCodeOf(err) {
	case contract.TraceDetailErrorInvalid:
		return http.StatusBadRequest, "monitoring.trace_detail_invalid"
	case contract.TraceDetailErrorDenied:
		return http.StatusForbidden, "monitoring.trace_detail_denied"
	case contract.TraceDetailErrorNotFound:
		return http.StatusNotFound, "monitoring.trace_detail_not_found"
	default:
		return http.StatusServiceUnavailable, "monitoring.trace_detail_unavailable"
	}
}

func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]string{"code": code})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json; charset=utf-8")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
