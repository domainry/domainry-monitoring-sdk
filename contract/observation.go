package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const Version = "domainry-monitoring-observation-v2"

var (
	stableKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*$`)
	hashPattern      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type Availability string

const (
	AvailabilityAvailable     Availability = "available"
	AvailabilityUnknown       Availability = "unknown"
	AvailabilityStale         Availability = "stale"
	AvailabilityNotConfigured Availability = "not_configured"
)

type OwnerStatus string

const (
	OwnerStatusHealthy     OwnerStatus = "healthy"
	OwnerStatusDegraded    OwnerStatus = "degraded"
	OwnerStatusUnavailable OwnerStatus = "unavailable"
	OwnerStatusUnknown     OwnerStatus = "unknown"
)

type CapacityState string

const (
	CapacityStateNormal    CapacityState = "normal"
	CapacityStateWarning   CapacityState = "warning"
	CapacityStateCritical  CapacityState = "critical"
	CapacityStateExhausted CapacityState = "exhausted"
	CapacityStateUnknown   CapacityState = "unknown"
)

type QueueState string

const (
	QueueStateConverging    QueueState = "converging"
	QueueStateStable        QueueState = "stable"
	QueueStateGrowing       QueueState = "growing"
	QueueStateNotConverging QueueState = "not_converging"
	QueueStateUnknown       QueueState = "unknown"
)

type DependencyState string

const (
	DependencyAvailable     DependencyState = "available"
	DependencyDegraded      DependencyState = "degraded"
	DependencyUnavailable   DependencyState = "unavailable"
	DependencyUnknown       DependencyState = "unknown"
	DependencyNotConfigured DependencyState = "not_configured"
)

type Identity struct {
	InstallationID  string `json:"installation_id,omitempty"`
	DeploymentID    string `json:"deployment_id,omitempty"`
	ServiceName     string `json:"service_name"`
	ServiceVersion  string `json:"service_version,omitempty"`
	TemplateID      string `json:"template_id,omitempty"`
	TemplateVersion string `json:"template_version,omitempty"`
}

func (identity Identity) Validate() error {
	if !stableKey(identity.ServiceName) {
		return fmt.Errorf("monitoring service_name is invalid")
	}
	for name, value := range map[string]string{
		"installation_id": identity.InstallationID,
		"deployment_id":   identity.DeploymentID,
	} {
		if value != "" && !stableKey(value) {
			return fmt.Errorf("monitoring %s is invalid", name)
		}
	}
	return nil
}

type OwnerDescriptor struct {
	ContractVersion  string   `json:"contract_version"`
	SchemaHash       string   `json:"schema_hash"`
	Owner            string   `json:"owner"`
	Module           string   `json:"module"`
	Service          string   `json:"service"`
	Topology         string   `json:"topology"`
	FreshnessSeconds int64    `json:"freshness_seconds"`
	CapacityKeys     []string `json:"capacity_keys"`
	QueueKeys        []string `json:"queue_keys"`
	DependencyKeys   []string `json:"dependency_keys"`
	SLOKeys          []string `json:"slo_keys"`
	ControlKeys      []string `json:"control_keys"`
}

// SealOwnerDescriptor canonicalizes declared keys and calculates the schema
// hash. Owners call it once when constructing their source-owned descriptor.
func SealOwnerDescriptor(descriptor OwnerDescriptor) OwnerDescriptor {
	descriptor.ContractVersion = Version
	descriptor.CapacityKeys = sortedCopy(descriptor.CapacityKeys)
	descriptor.QueueKeys = sortedCopy(descriptor.QueueKeys)
	descriptor.DependencyKeys = sortedCopy(descriptor.DependencyKeys)
	descriptor.SLOKeys = sortedCopy(descriptor.SLOKeys)
	descriptor.ControlKeys = sortedCopy(descriptor.ControlKeys)
	descriptor.SchemaHash = descriptorSchemaHash(descriptor)
	return descriptor
}

func (descriptor OwnerDescriptor) Validate() error {
	if descriptor.ContractVersion != Version {
		return fmt.Errorf("unsupported Monitoring observation contract %q", descriptor.ContractVersion)
	}
	if !hashPattern.MatchString(descriptor.SchemaHash) {
		return fmt.Errorf("monitoring owner schema_hash is invalid")
	}
	if descriptor.SchemaHash != descriptorSchemaHash(descriptor) {
		return fmt.Errorf("monitoring owner schema_hash does not match its declaration")
	}
	for name, value := range map[string]string{
		"owner":   descriptor.Owner,
		"module":  descriptor.Module,
		"service": descriptor.Service,
	} {
		if !stableKey(value) {
			return fmt.Errorf("monitoring owner %s is invalid", name)
		}
	}
	if descriptor.Topology != "module" && descriptor.Topology != "saas" {
		return fmt.Errorf("monitoring owner topology %q is invalid", descriptor.Topology)
	}
	if descriptor.FreshnessSeconds < 1 {
		return fmt.Errorf("monitoring owner freshness_seconds must be positive")
	}
	for name, keys := range map[string][]string{
		"capacity_keys":   descriptor.CapacityKeys,
		"queue_keys":      descriptor.QueueKeys,
		"dependency_keys": descriptor.DependencyKeys,
		"slo_keys":        descriptor.SLOKeys,
		"control_keys":    descriptor.ControlKeys,
	} {
		if err := validateKeys(keys); err != nil {
			return fmt.Errorf("monitoring owner %s: %w", name, err)
		}
	}
	return nil
}

type SignalMeta struct {
	Availability  Availability `json:"availability"`
	Known         bool         `json:"known"`
	Stale         bool         `json:"stale"`
	ObservedAt    time.Time    `json:"observed_at,omitempty"`
	Source        string       `json:"source"`
	Unit          string       `json:"unit"`
	WindowSeconds int64        `json:"window_seconds,omitempty"`
	ErrorCode     string       `json:"error_code,omitempty"`
}

func (meta SignalMeta) Validate() error {
	if !stableKey(meta.Source) || !stableKey(meta.Unit) {
		return fmt.Errorf("monitoring signal source or unit is invalid")
	}
	if meta.WindowSeconds < 0 {
		return fmt.Errorf("monitoring signal window_seconds cannot be negative")
	}
	switch meta.Availability {
	case AvailabilityAvailable:
		if !meta.Known || meta.Stale || meta.ObservedAt.IsZero() {
			return fmt.Errorf("available monitoring signal metadata is inconsistent")
		}
	case AvailabilityStale:
		if !meta.Known || !meta.Stale || meta.ObservedAt.IsZero() {
			return fmt.Errorf("stale monitoring signal metadata is inconsistent")
		}
	case AvailabilityUnknown:
		if meta.Known || meta.Stale || !stableKey(meta.ErrorCode) {
			return fmt.Errorf("unknown monitoring signal metadata is inconsistent")
		}
	case AvailabilityNotConfigured:
		if meta.Known || meta.Stale {
			return fmt.Errorf("not-configured monitoring signal metadata is inconsistent")
		}
	default:
		return fmt.Errorf("monitoring signal availability %q is invalid", meta.Availability)
	}
	return nil
}

type CapacityObservation struct {
	Key                  string        `json:"key"`
	Owner                string        `json:"owner"`
	ResourceKind         string        `json:"resource_kind"`
	Meta                 SignalMeta    `json:"meta"`
	Current              *float64      `json:"current,omitempty"`
	ConfiguredLimit      *float64      `json:"configured_limit,omitempty"`
	EffectiveLimit       *float64      `json:"effective_limit,omitempty"`
	Reserved             *float64      `json:"reserved,omitempty"`
	Headroom             *float64      `json:"headroom,omitempty"`
	UtilizationRatio     *float64      `json:"utilization_ratio,omitempty"`
	ArrivalRate          *float64      `json:"arrival_rate,omitempty"`
	CompletionRate       *float64      `json:"completion_rate,omitempty"`
	NetGrowthRate        *float64      `json:"net_growth_rate,omitempty"`
	Backlog              *float64      `json:"backlog,omitempty"`
	OldestAgeSeconds     *float64      `json:"oldest_age_seconds,omitempty"`
	WaitCountTotal       *float64      `json:"wait_count_total,omitempty"`
	WaitDurationTotal    *float64      `json:"wait_duration_seconds_total,omitempty"`
	DrainETASeconds      *float64      `json:"drain_eta_seconds,omitempty"`
	ExhaustionETASeconds *float64      `json:"exhaustion_eta_seconds,omitempty"`
	State                CapacityState `json:"state"`
	ThresholdProfile     string        `json:"threshold_profile"`
}

func (observation CapacityObservation) Normalize() CapacityObservation {
	if !observation.Meta.Known {
		return observation
	}
	if observation.ConfiguredLimit != nil {
		reserved := valueOrZero(observation.Reserved)
		effective := math.Max(*observation.ConfiguredLimit-reserved, 0)
		observation.EffectiveLimit = Number(effective)
		if observation.Current != nil {
			headroom := math.Max(effective-*observation.Current, 0)
			observation.Headroom = Number(headroom)
			if effective > 0 {
				observation.UtilizationRatio = Number(*observation.Current / effective)
			}
			if *observation.Current >= effective {
				observation.State = CapacityStateExhausted
			}
		}
	}
	if observation.ArrivalRate != nil && observation.CompletionRate != nil {
		netGrowth := *observation.ArrivalRate - *observation.CompletionRate
		observation.NetGrowthRate = Number(netGrowth)
		if observation.Backlog != nil && *observation.CompletionRate > *observation.ArrivalRate {
			observation.DrainETASeconds = Number(*observation.Backlog / (*observation.CompletionRate - *observation.ArrivalRate))
		}
		if observation.Headroom != nil && netGrowth > 0 {
			observation.ExhaustionETASeconds = Number(*observation.Headroom / netGrowth)
		}
	}
	return observation
}

func (observation CapacityObservation) Validate() error {
	if !stableKey(observation.Key) || !stableKey(observation.Owner) || !stableKey(observation.ResourceKind) || !stableKey(observation.ThresholdProfile) {
		return fmt.Errorf("monitoring capacity identity is invalid")
	}
	if err := observation.Meta.Validate(); err != nil {
		return err
	}
	values := []*float64{
		observation.Current, observation.ConfiguredLimit, observation.EffectiveLimit, observation.Reserved,
		observation.Headroom, observation.UtilizationRatio, observation.ArrivalRate, observation.CompletionRate,
		observation.Backlog, observation.OldestAgeSeconds, observation.WaitCountTotal, observation.WaitDurationTotal,
		observation.DrainETASeconds, observation.ExhaustionETASeconds,
	}
	for _, value := range values {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return fmt.Errorf("monitoring capacity contains an invalid numeric value")
		}
	}
	if observation.NetGrowthRate != nil && (math.IsNaN(*observation.NetGrowthRate) || math.IsInf(*observation.NetGrowthRate, 0)) {
		return fmt.Errorf("monitoring capacity net growth is invalid")
	}
	if observation.Meta.Known && observation.Current == nil {
		return fmt.Errorf("known monitoring capacity requires current")
	}
	if !observation.Meta.Known && hasNumber(values...) {
		return fmt.Errorf("unknown monitoring capacity cannot contain numeric values")
	}
	if !observation.Meta.Known && observation.NetGrowthRate != nil {
		return fmt.Errorf("unknown monitoring capacity cannot contain net growth")
	}
	switch observation.State {
	case CapacityStateNormal, CapacityStateWarning, CapacityStateCritical, CapacityStateExhausted:
		if !observation.Meta.Known {
			return fmt.Errorf("unknown monitoring capacity cannot have a known state")
		}
	case CapacityStateUnknown:
		if observation.Meta.Known {
			return fmt.Errorf("known monitoring capacity cannot have unknown state")
		}
	default:
		return fmt.Errorf("monitoring capacity state %q is invalid", observation.State)
	}
	return nil
}

type QueueObservation struct {
	Key              string     `json:"key"`
	Owner            string     `json:"owner"`
	Meta             SignalMeta `json:"meta"`
	Depth            *float64   `json:"depth,omitempty"`
	OldestAgeSeconds *float64   `json:"oldest_age_seconds,omitempty"`
	ArrivalRate      *float64   `json:"arrival_rate,omitempty"`
	CompletionRate   *float64   `json:"completion_rate,omitempty"`
	DrainETASeconds  *float64   `json:"drain_eta_seconds,omitempty"`
	CapacityKey      string     `json:"capacity_key,omitempty"`
	State            QueueState `json:"state"`
}

func (observation QueueObservation) Validate() error {
	if !stableKey(observation.Key) || !stableKey(observation.Owner) || (observation.CapacityKey != "" && !stableKey(observation.CapacityKey)) {
		return fmt.Errorf("monitoring queue identity is invalid")
	}
	if err := observation.Meta.Validate(); err != nil {
		return err
	}
	values := []*float64{observation.Depth, observation.OldestAgeSeconds, observation.ArrivalRate, observation.CompletionRate, observation.DrainETASeconds}
	for _, value := range values {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return fmt.Errorf("monitoring queue contains an invalid numeric value")
		}
	}
	if observation.Meta.Known && observation.Depth == nil {
		return fmt.Errorf("known monitoring queue requires depth")
	}
	if !observation.Meta.Known && hasNumber(values...) {
		return fmt.Errorf("unknown monitoring queue cannot contain numeric values")
	}
	switch observation.State {
	case QueueStateConverging, QueueStateStable, QueueStateGrowing, QueueStateNotConverging:
		if !observation.Meta.Known {
			return fmt.Errorf("unknown monitoring queue cannot have a known state")
		}
	case QueueStateUnknown:
		if observation.Meta.Known {
			return fmt.Errorf("known monitoring queue cannot have unknown state")
		}
	default:
		return fmt.Errorf("monitoring queue state %q is invalid", observation.State)
	}
	return nil
}

type DependencyObservation struct {
	Key            string          `json:"key"`
	Owner          string          `json:"owner"`
	Kind           string          `json:"kind"`
	Required       bool            `json:"required"`
	Meta           SignalMeta      `json:"meta"`
	State          DependencyState `json:"state"`
	LatencySeconds *float64        `json:"latency_seconds,omitempty"`
	ErrorRatio     *float64        `json:"error_ratio,omitempty"`
}

func (observation DependencyObservation) Validate() error {
	if !stableKey(observation.Key) || !stableKey(observation.Owner) || !stableKey(observation.Kind) {
		return fmt.Errorf("monitoring dependency identity is invalid")
	}
	if err := observation.Meta.Validate(); err != nil {
		return err
	}
	for _, value := range []*float64{observation.LatencySeconds, observation.ErrorRatio} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return fmt.Errorf("monitoring dependency contains an invalid numeric value")
		}
	}
	if observation.ErrorRatio != nil && *observation.ErrorRatio > 1 {
		return fmt.Errorf("monitoring dependency error_ratio cannot exceed one")
	}
	if !observation.Meta.Known && hasNumber(observation.LatencySeconds, observation.ErrorRatio) {
		return fmt.Errorf("unknown monitoring dependency cannot contain numeric values")
	}
	switch observation.State {
	case DependencyAvailable, DependencyDegraded, DependencyUnavailable:
		if !observation.Meta.Known {
			return fmt.Errorf("unknown monitoring dependency cannot have a known state")
		}
	case DependencyUnknown:
		if observation.Meta.Known || observation.Meta.Availability != AvailabilityUnknown {
			return fmt.Errorf("monitoring dependency unknown state is inconsistent")
		}
	case DependencyNotConfigured:
		if observation.Meta.Known || observation.Meta.Availability != AvailabilityNotConfigured {
			return fmt.Errorf("monitoring dependency not-configured state is inconsistent")
		}
	default:
		return fmt.Errorf("monitoring dependency state %q is invalid", observation.State)
	}
	return nil
}

type SLOInput struct {
	Key       string     `json:"key"`
	Owner     string     `json:"owner"`
	Meta      SignalMeta `json:"meta"`
	Objective *float64   `json:"objective,omitempty"`
	Total     *float64   `json:"total,omitempty"`
	Good      *float64   `json:"good,omitempty"`
	Bad       *float64   `json:"bad,omitempty"`
}

func (input SLOInput) Validate() error {
	if !stableKey(input.Key) || !stableKey(input.Owner) {
		return fmt.Errorf("monitoring SLO identity is invalid")
	}
	if err := input.Meta.Validate(); err != nil {
		return err
	}
	for _, value := range []*float64{input.Objective, input.Total, input.Good, input.Bad} {
		if value != nil && (math.IsNaN(*value) || math.IsInf(*value, 0) || *value < 0) {
			return fmt.Errorf("monitoring SLO contains an invalid numeric value")
		}
	}
	if input.Objective != nil && *input.Objective > 1 {
		return fmt.Errorf("monitoring SLO objective cannot exceed one")
	}
	if input.Meta.Known && (input.Objective == nil || input.Total == nil || input.Good == nil || input.Bad == nil) {
		return fmt.Errorf("known monitoring SLO input is incomplete")
	}
	if !input.Meta.Known && hasNumber(input.Objective, input.Total, input.Good, input.Bad) {
		return fmt.Errorf("unknown monitoring SLO cannot contain numeric values")
	}
	return nil
}

type ControlDescriptor struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	Effect     string `json:"effect"`
	Risk       string `json:"risk"`
	Permission string `json:"permission"`
}

func (control ControlDescriptor) Validate() error {
	label := strings.TrimSpace(control.Label)
	if !stableKey(control.Key) || label == "" || len(label) > 96 || !stableKey(control.Permission) {
		return fmt.Errorf("monitoring control identity is invalid")
	}
	for _, current := range label {
		if unicode.IsControl(current) {
			return fmt.Errorf("monitoring control label is invalid")
		}
	}
	if control.Effect != "write" || (control.Risk != "low" && control.Risk != "medium" && control.Risk != "high") {
		return fmt.Errorf("monitoring control policy is invalid")
	}
	return nil
}

type CollectionError struct {
	Owner string `json:"owner"`
	Code  string `json:"code"`
}

func (problem CollectionError) Validate() error {
	if !stableKey(problem.Owner) || !stableKey(problem.Code) {
		return fmt.Errorf("monitoring collection error is invalid")
	}
	return nil
}

type OwnerObservation struct {
	Descriptor   OwnerDescriptor         `json:"descriptor"`
	ObservedAt   time.Time               `json:"observed_at"`
	Status       OwnerStatus             `json:"status"`
	Capacities   []CapacityObservation   `json:"capacities"`
	Queues       []QueueObservation      `json:"queues"`
	Dependencies []DependencyObservation `json:"dependencies"`
	SLOInputs    []SLOInput              `json:"slo_inputs"`
	Controls     []ControlDescriptor     `json:"controls"`
}

func (observation OwnerObservation) Normalize() OwnerObservation {
	for index := range observation.Capacities {
		observation.Capacities[index] = observation.Capacities[index].Normalize()
	}
	slices.SortFunc(observation.Capacities, func(left, right CapacityObservation) int { return strings.Compare(left.Key, right.Key) })
	slices.SortFunc(observation.Queues, func(left, right QueueObservation) int { return strings.Compare(left.Key, right.Key) })
	slices.SortFunc(observation.Dependencies, func(left, right DependencyObservation) int { return strings.Compare(left.Key, right.Key) })
	slices.SortFunc(observation.SLOInputs, func(left, right SLOInput) int { return strings.Compare(left.Key, right.Key) })
	slices.SortFunc(observation.Controls, func(left, right ControlDescriptor) int { return strings.Compare(left.Key, right.Key) })
	return observation
}

func (observation OwnerObservation) Validate() error {
	if err := observation.Descriptor.Validate(); err != nil {
		return err
	}
	if observation.ObservedAt.IsZero() {
		return fmt.Errorf("monitoring owner observed_at is required")
	}
	switch observation.Status {
	case OwnerStatusHealthy, OwnerStatusDegraded, OwnerStatusUnavailable, OwnerStatusUnknown:
	default:
		return fmt.Errorf("monitoring owner status %q is invalid", observation.Status)
	}
	// Collection failures retain the source-owned descriptor so consumers know
	// what is absent. They deliberately do not synthesize zero-valued signals.
	if observation.Status == OwnerStatusUnknown && observation.empty() {
		return nil
	}
	if err := validateDeclared(observation.Descriptor.Owner, observation.Descriptor.CapacityKeys, observation.Capacities, func(value CapacityObservation) (string, string, error) {
		return value.Key, value.Owner, value.Validate()
	}); err != nil {
		return fmt.Errorf("monitoring capacities: %w", err)
	}
	if err := validateDeclared(observation.Descriptor.Owner, observation.Descriptor.QueueKeys, observation.Queues, func(value QueueObservation) (string, string, error) {
		return value.Key, value.Owner, value.Validate()
	}); err != nil {
		return fmt.Errorf("monitoring queues: %w", err)
	}
	if err := validateDeclared(observation.Descriptor.Owner, observation.Descriptor.DependencyKeys, observation.Dependencies, func(value DependencyObservation) (string, string, error) {
		return value.Key, value.Owner, value.Validate()
	}); err != nil {
		return fmt.Errorf("monitoring dependencies: %w", err)
	}
	if err := validateDeclared(observation.Descriptor.Owner, observation.Descriptor.SLOKeys, observation.SLOInputs, func(value SLOInput) (string, string, error) {
		return value.Key, value.Owner, value.Validate()
	}); err != nil {
		return fmt.Errorf("monitoring SLO inputs: %w", err)
	}
	controlKeys := make([]string, 0, len(observation.Controls))
	for _, control := range observation.Controls {
		if err := control.Validate(); err != nil {
			return err
		}
		controlKeys = append(controlKeys, control.Key)
	}
	if !sameKeys(observation.Descriptor.ControlKeys, controlKeys) {
		return fmt.Errorf("monitoring controls do not match descriptor")
	}
	return nil
}

func (observation OwnerObservation) empty() bool {
	return len(observation.Capacities) == 0 && len(observation.Queues) == 0 && len(observation.Dependencies) == 0 && len(observation.SLOInputs) == 0 && len(observation.Controls) == 0
}

type ObservationEnvelope struct {
	ContractVersion string             `json:"contract_version"`
	ObservedAt      time.Time          `json:"observed_at"`
	RuntimeID       string             `json:"runtime_id"`
	Identity        Identity           `json:"identity"`
	Owners          []OwnerObservation `json:"owners"`
	Errors          []CollectionError  `json:"collection_errors"`
}

func (envelope ObservationEnvelope) Validate() error {
	if envelope.ContractVersion != Version {
		return fmt.Errorf("unsupported Monitoring observation envelope %q", envelope.ContractVersion)
	}
	if !stableKey(envelope.RuntimeID) || envelope.ObservedAt.IsZero() {
		return fmt.Errorf("monitoring observation envelope identity is invalid")
	}
	if err := envelope.Identity.Validate(); err != nil {
		return err
	}
	owners := map[string]bool{}
	for _, observation := range envelope.Owners {
		if err := observation.Validate(); err != nil {
			return err
		}
		if owners[observation.Descriptor.Owner] {
			return fmt.Errorf("monitoring owner %q is duplicated", observation.Descriptor.Owner)
		}
		owners[observation.Descriptor.Owner] = true
	}
	for _, problem := range envelope.Errors {
		if err := problem.Validate(); err != nil {
			return err
		}
		if !owners[problem.Owner] {
			return fmt.Errorf("monitoring collection error owner %q is absent", problem.Owner)
		}
	}
	return nil
}

func Number(value float64) *float64 { return &value }

func UnknownMeta(source, unit, code string) SignalMeta {
	return SignalMeta{Availability: AvailabilityUnknown, Source: source, Unit: unit, ErrorCode: code}
}

func NotConfiguredMeta(source, unit string) SignalMeta {
	return SignalMeta{Availability: AvailabilityNotConfigured, Source: source, Unit: unit}
}

func AvailableMeta(observedAt time.Time, source, unit string, windowSeconds int64) SignalMeta {
	return SignalMeta{Availability: AvailabilityAvailable, Known: true, ObservedAt: observedAt.UTC(), Source: source, Unit: unit, WindowSeconds: windowSeconds}
}

func StaleMeta(observedAt time.Time, source, unit string, windowSeconds int64) SignalMeta {
	return SignalMeta{Availability: AvailabilityStale, Known: true, Stale: true, ObservedAt: observedAt.UTC(), Source: source, Unit: unit, WindowSeconds: windowSeconds}
}

func stableKey(value string) bool { return stableKeyPattern.MatchString(strings.TrimSpace(value)) }

func validateKeys(keys []string) error {
	if !slices.IsSorted(keys) {
		return fmt.Errorf("keys must be sorted")
	}
	previous := ""
	for _, key := range keys {
		if !stableKey(key) || key == previous {
			return fmt.Errorf("key %q is invalid or duplicated", key)
		}
		previous = key
	}
	return nil
}

func validateDeclared[T any](owner string, declared []string, values []T, inspect func(T) (string, string, error)) error {
	keys := make([]string, 0, len(values))
	for _, value := range values {
		key, signalOwner, err := inspect(value)
		if err != nil {
			return err
		}
		if signalOwner != owner {
			return fmt.Errorf("signal owner %q does not match descriptor owner %q", signalOwner, owner)
		}
		keys = append(keys, key)
	}
	if !sameKeys(declared, keys) {
		return fmt.Errorf("observed keys do not match descriptor")
	}
	return nil
}

func sameKeys(declared, actual []string) bool {
	actual = append([]string(nil), actual...)
	slices.Sort(actual)
	return slices.Equal(declared, actual)
}

func valueOrZero(value *float64) float64 {
	if value == nil {
		return 0
	}
	return *value
}

func hasNumber(values ...*float64) bool {
	for _, value := range values {
		if value != nil {
			return true
		}
	}
	return false
}

func descriptorSchemaHash(descriptor OwnerDescriptor) string {
	type schema struct {
		ContractVersion  string   `json:"contract_version"`
		Owner            string   `json:"owner"`
		Module           string   `json:"module"`
		Service          string   `json:"service"`
		Topology         string   `json:"topology"`
		FreshnessSeconds int64    `json:"freshness_seconds"`
		CapacityKeys     []string `json:"capacity_keys"`
		QueueKeys        []string `json:"queue_keys"`
		DependencyKeys   []string `json:"dependency_keys"`
		SLOKeys          []string `json:"slo_keys"`
		ControlKeys      []string `json:"control_keys"`
	}
	payload, err := json.Marshal(schema{
		ContractVersion: descriptor.ContractVersion, Owner: descriptor.Owner, Module: descriptor.Module,
		Service: descriptor.Service, Topology: descriptor.Topology, FreshnessSeconds: descriptor.FreshnessSeconds,
		CapacityKeys: descriptor.CapacityKeys, QueueKeys: descriptor.QueueKeys, DependencyKeys: descriptor.DependencyKeys,
		SLOKeys: descriptor.SLOKeys, ControlKeys: descriptor.ControlKeys,
	})
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func sortedCopy(values []string) []string {
	result := append([]string(nil), values...)
	slices.Sort(result)
	return result
}
