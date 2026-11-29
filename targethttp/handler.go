// Package targethttp exposes the protected typed observation surface owned by
// one standalone Domainry service. Prometheus metrics remain on the
// Foundation processhost ops listener and are not forwarded through here.
package targethttp

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

type Config struct {
	Application monitoringsdk.ApplicationRef
	Host        modulehost.Host
	Token       string
}

type Handler struct {
	runtimeID string
	host      modulehost.Host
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
	handler.mux.HandleFunc("GET "+monitoringsdk.InternalDescriptorPath, handler.authorize(handler.descriptor))
	handler.mux.HandleFunc("GET "+monitoringsdk.InternalSnapshotPath, handler.authorize(handler.snapshot))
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

func (*Handler) descriptor(response http.ResponseWriter, _ *http.Request) {
	writeJSON(response, http.StatusOK, monitoringsdk.Descriptor{
		ProtocolVersion: monitoringsdk.ProtocolVersionV2,
		Mode:            monitoringsdk.DeploymentModeSaaS,
		Capabilities:    []string{monitoringsdk.CapabilitySnapshot},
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

func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]string{"code": code})
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json; charset=utf-8")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
