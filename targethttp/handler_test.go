package targethttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

type targetHost struct{}

func (targetHost) Identity() contract.Identity {
	return contract.Identity{ServiceName: "domainry-identity", ServiceVersion: "test"}
}

func (targetHost) Providers() []modulehost.Provider { return []modulehost.Provider{} }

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

func TestTargetHTTPRejectsIncompleteConfiguration(t *testing.T) {
	if _, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Host: targetHost{}}); err == nil {
		t.Fatal("empty token accepted")
	}
	if _, err := New(Config{Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Token: "secret"}); err == nil {
		t.Fatal("nil host accepted")
	}
}
