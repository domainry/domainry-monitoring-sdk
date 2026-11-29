package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	TraceDetailContractVersion = "domainry-monitoring-trace-detail-v1"

	TraceDetailMediaTypeJSON = "application/json"
	TraceDetailMediaTypeText = "text/plain"

	TraceDetailMaxSections     = 32
	TraceDetailMaxSectionBytes = 64 << 10
	TraceDetailMaxPayloadBytes = 256 << 10
)

var traceDetailReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)

// TraceDetailRequest is a bounded selector derived from one safe Tempo span.
// Identity and authorization facts never come from this caller-controlled
// payload; the owning HTTP boundary supplies TraceDetailPrincipal separately.
type TraceDetailRequest struct {
	ContractVersion  string `json:"contract_version"`
	Owner            string `json:"owner"`
	OwnerExecutionID string `json:"owner_execution_id,omitempty"`
	ContentReference string `json:"content_reference,omitempty"`
	SpanKind         string `json:"span_kind"`
	OperationKey     string `json:"operation_key"`
	Attempt          *int   `json:"attempt,omitempty"`
	Step             *int   `json:"step,omitempty"`
}

func (request TraceDetailRequest) Validate() error {
	if request.ContractVersion != TraceDetailContractVersion {
		return fmt.Errorf("unsupported Monitoring trace detail contract %q", request.ContractVersion)
	}
	if !stableKey(request.Owner) || !stableKey(request.SpanKind) || !stableKey(request.OperationKey) {
		return errors.New("Monitoring trace detail selector identity is invalid")
	}
	if request.OwnerExecutionID == "" && request.ContentReference == "" {
		return errors.New("Monitoring trace detail selector requires an owner execution or content reference")
	}
	for name, value := range map[string]string{
		"owner_execution_id": request.OwnerExecutionID,
		"content_reference":  request.ContentReference,
	} {
		if value != "" && !traceDetailReferencePattern.MatchString(value) {
			return fmt.Errorf("Monitoring trace detail %s is invalid", name)
		}
	}
	if request.Attempt != nil && (*request.Attempt < 1 || *request.Attempt > 1024) {
		return errors.New("Monitoring trace detail attempt is invalid")
	}
	if request.Step != nil && (*request.Step < -1024 || *request.Step > 1_000_000) {
		return errors.New("Monitoring trace detail step is invalid")
	}
	return nil
}

// TraceDetailPrincipal is the authenticated actor projected by Monitor after
// exact Permission and data-scope checks. It deliberately contains no bearer
// token, raw AccessBundle, or caller-supplied authorization assertion.
type TraceDetailPrincipal struct {
	WorkspaceID           string `json:"workspace_id"`
	SubjectID             string `json:"subject_id"`
	RoleKey               string `json:"role_key,omitempty"`
	AuthorizationRevision string `json:"authorization_revision,omitempty"`
	RequestID             string `json:"request_id"`
}

func (principal TraceDetailPrincipal) Validate() error {
	for name, value := range map[string]string{
		"workspace_id": principal.WorkspaceID,
		"subject_id":   principal.SubjectID,
		"request_id":   principal.RequestID,
	} {
		if !boundedTraceDetailText(value, 256) {
			return fmt.Errorf("Monitoring trace detail principal %s is invalid", name)
		}
	}
	for name, value := range map[string]string{
		"role_key":               principal.RoleKey,
		"authorization_revision": principal.AuthorizationRevision,
	} {
		if value != "" && !boundedTraceDetailText(value, 256) {
			return fmt.Errorf("Monitoring trace detail principal %s is invalid", name)
		}
	}
	return nil
}

// TraceDetail contains only Owner-authorized, Owner-redacted presentation
// sections. The raw prompt, tool payload, SQL, document, or customer record
// remains in the owning module and is never copied into Tempo.
type TraceDetail struct {
	ContractVersion  string               `json:"contract_version"`
	Owner            string               `json:"owner"`
	OwnerExecutionID string               `json:"owner_execution_id,omitempty"`
	ContentReference string               `json:"content_reference,omitempty"`
	SpanKind         string               `json:"span_kind"`
	Title            string               `json:"title"`
	Sections         []TraceDetailSection `json:"sections"`
	Redacted         bool                 `json:"redacted"`
	RetrievedAt      time.Time            `json:"retrieved_at"`
}

type TraceDetailSection struct {
	Key             string          `json:"key"`
	Label           string          `json:"label"`
	MediaType       string          `json:"media_type"`
	Content         json.RawMessage `json:"content"`
	PayloadSHA256   string          `json:"payload_sha256"`
	OriginalBytes   int64           `json:"original_bytes"`
	Truncated       bool            `json:"truncated"`
	RedactionLabels []string        `json:"redaction_labels,omitempty"`
}

func (detail TraceDetail) ValidateFor(request TraceDetailRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if detail.ContractVersion != TraceDetailContractVersion || detail.Owner != request.Owner ||
		detail.OwnerExecutionID != request.OwnerExecutionID || detail.ContentReference != request.ContentReference ||
		detail.SpanKind != request.SpanKind {
		return errors.New("Monitoring trace detail response does not match its selector")
	}
	if !detail.Redacted {
		return errors.New("Monitoring trace detail response must be Owner-redacted")
	}
	if !boundedTraceDetailText(detail.Title, 256) || detail.RetrievedAt.IsZero() {
		return errors.New("Monitoring trace detail response metadata is invalid")
	}
	if len(detail.Sections) < 1 || len(detail.Sections) > TraceDetailMaxSections {
		return errors.New("Monitoring trace detail section count is invalid")
	}
	seen := make(map[string]struct{}, len(detail.Sections))
	total := 0
	for _, section := range detail.Sections {
		if _, duplicated := seen[section.Key]; duplicated {
			return fmt.Errorf("Monitoring trace detail section %q is duplicated", section.Key)
		}
		seen[section.Key] = struct{}{}
		if err := section.Validate(); err != nil {
			return err
		}
		total += len(section.Content)
		if total > TraceDetailMaxPayloadBytes {
			return errors.New("Monitoring trace detail payload is too large")
		}
	}
	return nil
}

func (section TraceDetailSection) Validate() error {
	if !stableKey(section.Key) || !boundedTraceDetailText(section.Label, 128) {
		return errors.New("Monitoring trace detail section identity is invalid")
	}
	if section.MediaType != TraceDetailMediaTypeJSON && section.MediaType != TraceDetailMediaTypeText {
		return fmt.Errorf("Monitoring trace detail section %q has unsupported media type", section.Key)
	}
	if len(section.Content) == 0 || len(section.Content) > TraceDetailMaxSectionBytes || !json.Valid(section.Content) {
		return fmt.Errorf("Monitoring trace detail section %q content is invalid", section.Key)
	}
	digest := sha256.Sum256(section.Content)
	if section.PayloadSHA256 != hex.EncodeToString(digest[:]) {
		return fmt.Errorf("Monitoring trace detail section %q digest is invalid", section.Key)
	}
	if section.OriginalBytes < 0 || section.Truncated && section.OriginalBytes <= int64(len(section.Content)) {
		return fmt.Errorf("Monitoring trace detail section %q size evidence is invalid", section.Key)
	}
	seen := map[string]struct{}{}
	for _, label := range section.RedactionLabels {
		if !stableKey(label) {
			return fmt.Errorf("Monitoring trace detail section %q redaction label is invalid", section.Key)
		}
		if _, duplicated := seen[label]; duplicated {
			return fmt.Errorf("Monitoring trace detail section %q repeats a redaction label", section.Key)
		}
		seen[label] = struct{}{}
	}
	return nil
}

type TraceDetailErrorCode string

const (
	TraceDetailErrorInvalid          TraceDetailErrorCode = "invalid"
	TraceDetailErrorDenied           TraceDetailErrorCode = "denied"
	TraceDetailErrorNotFound         TraceDetailErrorCode = "not_found"
	TraceDetailErrorUnavailable      TraceDetailErrorCode = "unavailable"
	TraceDetailErrorAuditUnavailable TraceDetailErrorCode = "audit_unavailable"
)

type TraceDetailError struct {
	Code TraceDetailErrorCode
	Err  error
}

func (failure *TraceDetailError) Error() string {
	if failure == nil {
		return ""
	}
	return "Monitoring trace detail " + string(failure.Code)
}

func (failure *TraceDetailError) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.Err
}

func NewTraceDetailError(code TraceDetailErrorCode, err error) error {
	switch code {
	case TraceDetailErrorInvalid, TraceDetailErrorDenied, TraceDetailErrorNotFound, TraceDetailErrorUnavailable, TraceDetailErrorAuditUnavailable:
		return &TraceDetailError{Code: code, Err: err}
	default:
		return &TraceDetailError{Code: TraceDetailErrorUnavailable, Err: err}
	}
}

func TraceDetailErrorCodeOf(err error) TraceDetailErrorCode {
	var failure *TraceDetailError
	if errors.As(err, &failure) {
		return failure.Code
	}
	return TraceDetailErrorUnavailable
}

func boundedTraceDetailText(value string, maximum int) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	runes := []rune(value)
	if len(runes) > maximum {
		return false
	}
	for _, current := range runes {
		if unicode.IsControl(current) {
			return false
		}
	}
	return true
}
