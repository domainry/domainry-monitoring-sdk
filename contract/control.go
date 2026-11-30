package contract

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const ControlContractVersion = "domainry-monitoring-control-v2"

var controlReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

// ControlRequest is the bounded recovery command accepted by Monitoring. It
// identifies one source-owned control and, when required by that Owner, one
// authoritative resource. Identity facts and the idempotency key are supplied
// separately by the authenticated transport boundary.
type ControlRequest struct {
	ContractVersion  string `json:"contract_version"`
	Owner            string `json:"owner"`
	Control          string `json:"control"`
	ResourceType     string `json:"resource_type,omitempty"`
	ResourceID       string `json:"resource_id,omitempty"`
	Reason           string `json:"reason"`
	Reference        string `json:"reference,omitempty"`
	ExpectedRevision *int64 `json:"expected_revision,omitempty"`
}

func (request ControlRequest) Validate() error {
	if request.ContractVersion != ControlContractVersion {
		return fmt.Errorf("unsupported Monitoring control contract %q", request.ContractVersion)
	}
	if !stableKey(request.Owner) || !stableKey(request.Control) {
		return errors.New("Monitoring control identity is invalid")
	}
	if (request.ResourceType == "") != (request.ResourceID == "") {
		return errors.New("Monitoring control target is incomplete")
	}
	if request.ResourceType != "" && (!stableKey(request.ResourceType) || !controlReferencePattern.MatchString(request.ResourceID)) {
		return errors.New("Monitoring control target is invalid")
	}
	if !boundedControlText(request.Reason, 512) {
		return errors.New("Monitoring control reason is invalid")
	}
	if request.Reference != "" && !boundedControlText(request.Reference, 256) {
		return errors.New("Monitoring control reference is invalid")
	}
	if request.ExpectedRevision != nil && *request.ExpectedRevision < 0 {
		return errors.New("Monitoring control expected revision is invalid")
	}
	return nil
}

// ControlPrincipal is the authenticated actor projected only after Monitor
// has checked monitoring.control.execute and the exact Owner permission with
// DataScopeAll. Browser credentials are intentionally not serializable here.
type ControlPrincipal struct {
	WorkspaceID           string `json:"workspace_id"`
	SubjectID             string `json:"subject_id"`
	RoleKey               string `json:"role_key,omitempty"`
	AuthorizationRevision string `json:"authorization_revision,omitempty"`
	RequestID             string `json:"request_id"`
}

func (principal ControlPrincipal) Validate() error {
	for name, value := range map[string]string{
		"workspace_id": principal.WorkspaceID,
		"subject_id":   principal.SubjectID,
		"request_id":   principal.RequestID,
	} {
		if !boundedControlText(value, 256) {
			return fmt.Errorf("Monitoring control principal %s is invalid", name)
		}
	}
	for name, value := range map[string]string{
		"role_key":               principal.RoleKey,
		"authorization_revision": principal.AuthorizationRevision,
	} {
		if value != "" && !boundedControlText(value, 256) {
			return fmt.Errorf("Monitoring control principal %s is invalid", name)
		}
	}
	return nil
}

// ControlReceipt is safe, bounded evidence for one durable recovery command.
// Owner payloads, credentials and arbitrary database values are never copied
// into the receipt.
type ControlReceipt struct {
	ContractVersion string               `json:"contract_version"`
	Owner           string               `json:"owner"`
	Control         string               `json:"control"`
	ResourceType    string               `json:"resource_type,omitempty"`
	ResourceID      string               `json:"resource_id,omitempty"`
	OperationID     string               `json:"operation_id"`
	Outcome         string               `json:"outcome"`
	ResourceState   string               `json:"resource_state,omitempty"`
	Revision        *int64               `json:"revision,omitempty"`
	Replayed        bool                 `json:"replayed"`
	ExecutedAt      time.Time            `json:"executed_at"`
	Verification    *ControlVerification `json:"verification,omitempty"`
}

// ControlVerification is fresh, source-owned evidence observed after the
// mutation receipt was committed. Pending is not success: async controls stay
// pending until their authoritative resource has reached the recovered state
// and the target has left its Owner's recovery queue.
type ControlVerification struct {
	Status        string    `json:"status"`
	ResourceState string    `json:"resource_state"`
	Revision      *int64    `json:"revision,omitempty"`
	QueueKey      string    `json:"queue_key,omitempty"`
	QueueState    string    `json:"queue_state,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
}

const (
	ControlVerificationPending  = "pending"
	ControlVerificationVerified = "verified"
	ControlVerificationFailed   = "failed"

	ControlQueuePending       = "pending"
	ControlQueueConverged     = "converged"
	ControlQueueNotConverging = "not_converging"
)

// ValidateExecutionFor validates the durable mutation receipt before Runtime
// attaches a fresh verification. Owner executors use this method because the
// verifier is deliberately a separate read-only source-owned port.
func (receipt ControlReceipt) ValidateExecutionFor(request ControlRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	if receipt.ContractVersion != ControlContractVersion || receipt.Owner != request.Owner || receipt.Control != request.Control ||
		receipt.ResourceType != request.ResourceType || receipt.ResourceID != request.ResourceID {
		return errors.New("Monitoring control receipt does not match its request")
	}
	if !controlReferencePattern.MatchString(receipt.OperationID) || receipt.Outcome != "succeeded" || receipt.ExecutedAt.IsZero() {
		return errors.New("Monitoring control receipt metadata is invalid")
	}
	if receipt.ResourceState != "" && !stableKey(receipt.ResourceState) {
		return errors.New("Monitoring control resource state is invalid")
	}
	if receipt.Revision != nil && *receipt.Revision < 0 {
		return errors.New("Monitoring control revision is invalid")
	}
	return nil
}

func (receipt ControlReceipt) ValidateFor(request ControlRequest) error {
	if err := receipt.ValidateExecutionFor(request); err != nil {
		return err
	}
	if receipt.Verification == nil {
		return errors.New("Monitoring control verification is required")
	}
	return receipt.Verification.Validate()
}

func (verification ControlVerification) Validate() error {
	if verification.Status != ControlVerificationPending && verification.Status != ControlVerificationVerified && verification.Status != ControlVerificationFailed {
		return errors.New("Monitoring control verification status is invalid")
	}
	if !stableKey(verification.ResourceState) || verification.ObservedAt.IsZero() {
		return errors.New("Monitoring control verification evidence is invalid")
	}
	if verification.Revision != nil && *verification.Revision < 0 {
		return errors.New("Monitoring control verification revision is invalid")
	}
	if (verification.QueueKey == "") != (verification.QueueState == "") {
		return errors.New("Monitoring control queue verification is incomplete")
	}
	if verification.QueueKey != "" {
		if !stableKey(verification.QueueKey) || (verification.QueueState != ControlQueuePending && verification.QueueState != ControlQueueConverged && verification.QueueState != ControlQueueNotConverging) {
			return errors.New("Monitoring control queue verification is invalid")
		}
	}
	if verification.Status == ControlVerificationVerified && verification.QueueState != "" && verification.QueueState != ControlQueueConverged {
		return errors.New("verified Monitoring control has not converged")
	}
	if verification.Status == ControlVerificationPending && verification.QueueState == ControlQueueNotConverging {
		return errors.New("pending Monitoring control cannot be not-converging")
	}
	return nil
}

func ValidateControlIdempotencyKey(value string) error {
	if !boundedControlText(value, 256) {
		return errors.New("Monitoring control idempotency key is invalid")
	}
	return nil
}

type ControlErrorCode string

const (
	ControlErrorInvalid          ControlErrorCode = "invalid"
	ControlErrorDenied           ControlErrorCode = "denied"
	ControlErrorNotFound         ControlErrorCode = "not_found"
	ControlErrorConflict         ControlErrorCode = "conflict"
	ControlErrorInProgress       ControlErrorCode = "in_progress"
	ControlErrorAuditUnavailable ControlErrorCode = "audit_unavailable"
	ControlErrorUnavailable      ControlErrorCode = "unavailable"
)

type ControlError struct {
	Code  ControlErrorCode
	Cause error
}

func (failure *ControlError) Error() string {
	if failure == nil {
		return "Monitoring control unavailable"
	}
	return "Monitoring control " + string(failure.Code)
}

func (failure *ControlError) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.Cause
}

func NewControlError(code ControlErrorCode, cause error) error {
	switch code {
	case ControlErrorInvalid, ControlErrorDenied, ControlErrorNotFound, ControlErrorConflict, ControlErrorInProgress, ControlErrorAuditUnavailable, ControlErrorUnavailable:
		return &ControlError{Code: code, Cause: cause}
	default:
		return &ControlError{Code: ControlErrorUnavailable, Cause: cause}
	}
}

func ControlErrorCodeOf(err error) ControlErrorCode {
	var failure *ControlError
	if errors.As(err, &failure) {
		return failure.Code
	}
	return ControlErrorUnavailable
}

func boundedControlText(value string, maximum int) bool {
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
