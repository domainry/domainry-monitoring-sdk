// Package remote implements the Monitor-side client for pulling protected
// target snapshots. It never pushes Runtime observations into Monitoring.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/telemetry"
	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	"github.com/domainry/domainry-monitoring-sdk/contract"
)

const (
	DescriptorPath          = "/internal/monitoring/v2/descriptor"
	SnapshotPath            = "/internal/monitoring/v2/snapshot"
	defaultTimeout          = 10 * time.Second
	defaultMaxResponseBytes = int64(2 << 20)
)

type Config struct {
	Endpoint         string
	Token            string
	Timeout          time.Duration
	MaxResponseBytes int64
	Client           *http.Client
}

func ConfigFromEnvironment() Config {
	timeout := defaultTimeout
	if value := strings.TrimSpace(os.Getenv("DOMAINRY_MONITORING_TARGET_TIMEOUT")); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil && parsed > 0 {
			timeout = parsed
		}
	}
	return Config{
		Endpoint: strings.TrimRight(strings.TrimSpace(os.Getenv("DOMAINRY_MONITORING_TARGET_ENDPOINT")), "/"),
		Token:    strings.TrimSpace(os.Getenv("DOMAINRY_MONITORING_TARGET_TOKEN")),
		Timeout:  timeout,
	}
}

type Client struct {
	endpoint         string
	token            string
	timeout          time.Duration
	maxResponseBytes int64
	httpClient       *http.Client
}

func NewClient(config Config) (*Client, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(config.Endpoint), "/")
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("Monitoring target endpoint is invalid")
	}
	token := strings.TrimSpace(config.Token)
	if token == "" {
		return nil, fmt.Errorf("Monitoring target token is required")
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes <= 0 {
		maxResponseBytes = defaultMaxResponseBytes
	}
	httpClient := config.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: timeout}
	}
	return &Client{
		endpoint: endpoint, token: token, timeout: timeout, maxResponseBytes: maxResponseBytes,
		httpClient: telemetry.InstrumentHTTPClient(httpClient, "github.com/domainry/domainry-monitoring-sdk/remote"),
	}, nil
}

func (client *Client) Descriptor(ctx context.Context) (monitoringsdk.Descriptor, error) {
	var descriptor monitoringsdk.Descriptor
	if err := client.get(ctx, DescriptorPath, &descriptor); err != nil {
		return descriptor, fmt.Errorf("fetch Monitoring target descriptor: %w", err)
	}
	if err := descriptor.Validate(); err != nil {
		return descriptor, fmt.Errorf("validate Monitoring target descriptor: %w", err)
	}
	return descriptor, nil
}

func (client *Client) Snapshot(ctx context.Context) (contract.ObservationEnvelope, error) {
	var snapshot contract.ObservationEnvelope
	if err := client.get(ctx, SnapshotPath, &snapshot); err != nil {
		return snapshot, fmt.Errorf("fetch Monitoring target snapshot: %w", err)
	}
	if err := snapshot.Validate(); err != nil {
		return snapshot, fmt.Errorf("validate Monitoring target snapshot: %w", err)
	}
	return snapshot, nil
}

func (client *Client) get(ctx context.Context, path string, output any) error {
	requestContext, cancel := context.WithTimeout(ctx, client.timeout)
	defer cancel()
	requestContext = telemetry.WithHTTPClientOperation(requestContext, "monitoring.target.pull")
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, client.endpoint+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+client.token)
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", response.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, client.maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if int64(len(payload)) > client.maxResponseBytes {
		return fmt.Errorf("response exceeds %d bytes", client.maxResponseBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("decode response: trailing JSON value")
	}
	return nil
}
