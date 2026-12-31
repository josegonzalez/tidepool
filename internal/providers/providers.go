// Package providers is Tidepool's provider framework (PRD §7.3): the
// contract every provider type meets, the calls Tidepool makes, the state
// blobs it keeps for them in the database, and each provider's health.
//
// A provider is called one mode at a time with a Request and answers a
// Response. Script providers (internal/providers/script) are executables
// that read the request as JSON on stdin and write the response as JSON
// on stdout (§7.3.1). A provider that doesn't support a mode answers
// ErrUnsupported (a script exits 64). Any other failure is an *Error.
//
// The Service resolves a provider by the name a template gives, hands
// the resource's stored state blob to each call and stores the one the
// response returns, and marks a provider degraded when its calls keep
// failing (§7.3.4).
//
// Values that come from a template reach a provider as structured data
// only, never through a shell (§7.28).
package providers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
)

// Mode is what one call asks a provider to do (§7.3.1).
type Mode string

// The modes.
const (
	ModeCreate             Mode = "create"
	ModeStart              Mode = "start"
	ModeStop               Mode = "stop"
	ModeDestroy            Mode = "destroy"
	ModeStatus             Mode = "status"
	ModeList               Mode = "list"
	ModeVolumeCreate       Mode = "volume-create"
	ModeVolumeAttach       Mode = "volume-attach"
	ModeVolumeDetach       Mode = "volume-detach"
	ModeVolumeDelete       Mode = "volume-delete"
	ModeVolumeResize       Mode = "volume-resize"
	ModeSnapshotCreate     Mode = "snapshot-create"
	ModeSnapshotDelete     Mode = "snapshot-delete"
	ModeVolumeFromSnapshot Mode = "volume-from-snapshot"
	ModeRegions            Mode = "regions"
	ModeSizes              Mode = "sizes"
	// ModeModes asks for the modes the provider supports.
	ModeModes Mode = "modes"
)

// Modes lists every mode in the PRD's order.
var Modes = []Mode{
	ModeCreate, ModeStart, ModeStop, ModeDestroy, ModeStatus, ModeList,
	ModeVolumeCreate, ModeVolumeAttach, ModeVolumeDetach, ModeVolumeDelete, ModeVolumeResize,
	ModeSnapshotCreate, ModeSnapshotDelete, ModeVolumeFromSnapshot,
	ModeRegions, ModeSizes, ModeModes,
}

// Valid reports whether m is one of Modes.
func (m Mode) Valid() bool { return slices.Contains(Modes, m) }

// ContractVersion is the request's version field: a script can refuse a
// request shape it doesn't know.
const ContractVersion = 1

// Request is one call to a provider. Fields a mode doesn't use are left
// empty and out of the JSON.
type Request struct {
	// Version is ContractVersion; Call sets it.
	Version int `json:"version"`
	// Mode is what the call asks for.
	Mode Mode `json:"mode"`
	// Provider is the provider's name; Call sets it.
	Provider string `json:"provider"`
	// ProviderID is the provider's id, and Resource what the call is
	// about, such as "vm:<id>", or "" for list, regions, sizes and modes; the
	// Service sets both. They aren't sent to scripts, whose state blob
	// the Service keeps; a provider type that keeps state of its own,
	// such as OpenTofu's, keys it by them (StateKey).
	ProviderID string `json:"-"`
	Resource   string `json:"-"`
	// VM is the server the call is for, for create.
	VM *VM `json:"vm,omitempty"`
	// Template is the template's infra fields, for create.
	Template *Template `json:"template,omitempty"`
	// Region is where the resource is, or is to be made.
	Region string `json:"region,omitempty"`
	// Labels are put on every resource the call makes (§7.1.4); list
	// finds resources by them.
	Labels map[string]string `json:"labels,omitempty"`
	// UserData is the server's cloud-init user-data (§7.4.2), passed to
	// the instance unchanged.
	UserData string `json:"user_data,omitempty"`
	// InstanceID is the provider's id of the instance the call is for.
	InstanceID string `json:"instance_id,omitempty"`
	// Volumes are the volumes a create attaches.
	Volumes []Volume `json:"volumes,omitempty"`
	// Volume is the volume a volume mode is for.
	Volume *Volume `json:"volume,omitempty"`
	// SnapshotID is the provider's id of the snapshot a snapshot mode
	// is for.
	SnapshotID string `json:"snapshot_id,omitempty"`
	// State is the state blob the last call for this resource returned,
	// or null; the Service fills it in.
	State json.RawMessage `json:"state"`
	// Secret, when set, is a value the request carries, such as the join
	// token in its user-data, that the Service keeps out of the error it
	// records in the provider's health. It isn't sent.
	Secret string `json:"-"`
}

// VM is the server a call is for: Tidepool's id for it, its name and
// its owner's user name (§7.3.2).
type VM struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Owner string `json:"owner,omitempty"`
}

// Template is a template's infra fields (§7.2).
type Template struct {
	ID      string `json:"id,omitempty"`
	Version int    `json:"version,omitempty"`
	Image   string `json:"image,omitempty"`
	Size    string `json:"size,omitempty"`
	Arch    string `json:"arch,omitempty"`
	// ProviderOptions are the template's provider_options (§7.2): choices
	// the provider defines and checks itself, such as a container
	// runtime.
	ProviderOptions map[string]string `json:"provider_options,omitempty"`
}

// Volume is a volume spec (§7.9).
type Volume struct {
	// ID is the provider's id of the volume, once it exists.
	ID string `json:"id,omitempty"`
	// Kind is home or data.
	Kind string `json:"kind,omitempty"`
	// SizeBytes is the volume's size.
	SizeBytes int64 `json:"size_bytes,omitempty"`
	// MountPath is where the agent mounts it.
	MountPath string `json:"mount_path,omitempty"`
}

// Response is what a provider answers.
type Response struct {
	// Result is the mode's result, as JSON; Decode reads it.
	Result json.RawMessage
	// State says what to do with the resource's state blob.
	State StateChange
	// CostEstimate is the provider's estimate, when it gives one (§7.21).
	CostEstimate *CostEstimate
	// CostProblem says why an estimate the provider gave was dropped
	// (see CheckEstimate); CostEstimate is then nil.
	CostProblem string
}

// StateChange is what a response does to the stored state blob: an
// absent state keeps it, null deletes it, and any other value replaces
// it.
type StateChange struct {
	// Set reports that the response gave a state.
	Set bool
	// Value is the new blob; nil with Set deletes it.
	Value json.RawMessage
}

// CostEstimate is a provider's cost estimate (§7.21.2): an hourly rate
// for the instance and a monthly rate for each volume, in cents.
type CostEstimate struct {
	HourlyCents  float64            `json:"hourly_cents"`
	MonthlyCents map[string]float64 `json:"volume_monthly_cents,omitempty"`
}

// MaxHourlyCents is the largest hourly rate an estimate may give an
// instance, $10,000 an hour, and MaxMonthlyCents the largest monthly rate
// for a volume, that rate over a month. Anything larger is taken for a
// provider's mistake rather than a price.
const (
	MaxHourlyCents  = 1e6
	MaxMonthlyCents = MaxHourlyCents * 730
)

// CheckEstimate returns the estimate when each of its rates is a finite
// number from 0 to its ceiling, and otherwise nil with why, so a broken
// or hostile provider can't skew budgets or quotas (§7.21.2).
func CheckEstimate(est *CostEstimate) (*CostEstimate, string) {
	if est == nil {
		return nil, ""
	}
	bad := func(v, ceiling float64) bool { return math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > ceiling }
	if bad(est.HourlyCents, MaxHourlyCents) {
		return nil, fmt.Sprintf("the hourly rate %v is not from 0 to %v cents", est.HourlyCents, float64(MaxHourlyCents))
	}
	for name, v := range est.MonthlyCents {
		if bad(v, MaxMonthlyCents) {
			return nil, fmt.Sprintf("the monthly rate %v of volume %q is not from 0 to %v cents", v, name, float64(MaxMonthlyCents))
		}
	}
	return est, ""
}

// Decode reads the response's result into v, refusing fields v doesn't
// have. An empty result decodes as an empty object.
func (r Response) Decode(v any) error {
	data := r.Result
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		data = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("the result doesn't match the mode: %w", err)
	}
	return nil
}

// MaxResponse is the largest response a provider may write, and so the
// largest state blob.
const MaxResponse = 1 << 20

// atEOF reports whether nothing but white space follows what dec read.
func atEOF(dec *json.Decoder) bool {
	_, err := dec.Token()
	return err == io.EOF
}

// ParseResponse reads a provider's response: a JSON object with an
// optional result, state and cost_estimate, and nothing after it. Empty
// output is an empty response.
func ParseResponse(out []byte) (Response, error) {
	if len(bytes.TrimSpace(out)) == 0 {
		return Response{}, nil
	}
	// The keys are read raw so an explicit null state can be told from
	// an absent one.
	var keys map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(out))
	if err := dec.Decode(&keys); err != nil || keys == nil || !atEOF(dec) {
		return Response{}, errors.New("the output must be one JSON object")
	}
	var resp Response
	for k, v := range keys {
		isNull := bytes.Equal(v, []byte("null"))
		switch k {
		case "result":
			resp.Result = v
		case "state":
			resp.State = StateChange{Set: true}
			if !isNull {
				resp.State.Value = v
			}
		case "cost_estimate":
			if isNull {
				continue
			}
			cdec := json.NewDecoder(bytes.NewReader(v))
			cdec.DisallowUnknownFields()
			if err := cdec.Decode(&resp.CostEstimate); err != nil {
				return Response{}, fmt.Errorf("the output's cost_estimate is invalid: %w", err)
			}
			resp.CostEstimate, resp.CostProblem = CheckEstimate(resp.CostEstimate)
		default:
			return Response{}, fmt.Errorf("the output has an unknown key %q", k)
		}
	}
	return resp, nil
}

// Results of the modes, for Response.Decode.

// Addresses are an instance's addresses.
type Addresses struct {
	Public  []string `json:"public,omitempty"`
	Private []string `json:"private,omitempty"`
}

// CreateResult is create's result.
type CreateResult struct {
	InstanceID string    `json:"instance_id"`
	Addresses  Addresses `json:"addresses"`
}

// StartResult is start's result. UserDataDelivered says the provider put
// the request's user-data, with its fresh join token, on the instance
// before or as it booted (§7.4.5); a provider that leaves it out can't,
// so a server whose agent certificate expired while it was stopped
// can't rejoin.
type StartResult struct {
	UserDataDelivered bool `json:"user_data_delivered,omitempty"`
}

// Instance states a provider reports.
const (
	StateRunning = "running"
	StateStopped = "stopped"
	StatePending = "pending"
	// StateGone means the instance doesn't exist (any more).
	StateGone = "gone"
)

// StatusResult is status's result.
type StatusResult struct {
	State     string    `json:"state"`
	Addresses Addresses `json:"addresses"`
}

// Instance is one instance list finds.
type Instance struct {
	InstanceID string            `json:"instance_id"`
	State      string            `json:"state"`
	Labels     map[string]string `json:"labels"`
}

// ListResult is list's result.
type ListResult struct {
	Instances []Instance `json:"instances"`
}

// VolumeResult is the result of volume-create and volume-from-snapshot.
type VolumeResult struct {
	VolumeID string `json:"volume_id"`
}

// SnapshotResult is snapshot-create's result. SizeBytes, optional, is
// how much storage the snapshot takes, which the storage quota counts
// (§7.29); without it the source volume's size counts.
type SnapshotResult struct {
	SnapshotID string `json:"snapshot_id"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
}

// RegionsResult is regions' result.
type RegionsResult struct {
	Regions []string `json:"regions"`
}

// SizesResult is sizes' result.
type SizesResult struct {
	Sizes []string `json:"sizes"`
}

// ModesResult is modes' result: every mode the provider supports.
type ModesResult struct {
	Modes []Mode `json:"modes"`
}
