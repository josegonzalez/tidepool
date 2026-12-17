package tofu

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
)

// A module is applied again with the same inputs to start, stop and
// refresh a server, while those calls carry only the instance's id. So
// each resource's last inputs are kept, beside its state, as a record of
// kind tofu-inputs: the variables, what power was last applied, and the
// instance the module answered, which is also what list reports. The
// record holds the user-data, so it is sealed with the state key.

// StateKindInputs is the provider_state kind of a resource's record.
const StateKindInputs = "tofu-inputs"

// record is a resource's last inputs and what they made.
type record struct {
	Vars       map[string]any    `json:"vars"`
	InstanceID string            `json:"instance_id"`
	Labels     map[string]string `json:"labels"`
}

// Power values of tidepool_power.
const (
	powerOn  = "on"
	powerOff = "off"
)

// userData is the record's user-data input.
func userData(r *record) string {
	s, _ := r.Vars["tidepool_user_data"].(string)
	return s
}

func (r record) power() string {
	if p, _ := r.Vars["tidepool_power"].(string); p == powerOff {
		return powerOff
	}
	return powerOn
}

// varsFor returns the module's variables for a create request (§7.3.2).
func varsFor(req providers.Request) map[string]any {
	vm := map[string]any{"id": "", "name": "", "owner": "", "region": req.Region, "labels": orEmpty(req.Labels)}
	if req.VM != nil {
		vm["id"], vm["name"], vm["owner"] = req.VM.ID, req.VM.Name, req.VM.Owner
	}
	template := map[string]any{}
	if req.Template != nil {
		b, _ := json.Marshal(req.Template)
		_ = json.Unmarshal(b, &template)
	}
	// A template's provider options are the module's own settings, a
	// map of strings, and a variable of their own.
	options, _ := template["provider_options"].(map[string]any)
	if options == nil {
		options = map[string]any{}
	}
	volumes := req.Volumes
	if volumes == nil {
		volumes = []providers.Volume{}
	}
	return map[string]any{
		"tidepool_vm":               vm,
		"tidepool_template":         template,
		"tidepool_provider_options": options,
		"tidepool_user_data":        req.UserData,
		"tidepool_volumes":          volumes,
		"tidepool_power":            powerOn,
	}
}

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return maps.Clone(m)
}

func loadRecord(ctx context.Context, st *store.Store, stateKey []byte, key string) (*record, error) {
	var data []byte
	err := st.ReadDB().QueryRowContext(ctx, `SELECT state FROM provider_state WHERE resource_key = ? AND kind = ?`,
		key, StateKindInputs).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tofu: reading the inputs of %s: %w", key, err)
	}
	return decodeRecord(stateKey, key, data)
}

func decodeRecord(stateKey []byte, key string, data []byte) (*record, error) {
	plain, err := unseal(stateKey, key, data)
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(plain, &r); err != nil {
		return nil, fmt.Errorf("tofu: the inputs of %s are invalid: %w", key, err)
	}
	return &r, nil
}

func saveRecord(ctx context.Context, st *store.Store, stateKey []byte, key string, r *record, now time.Time) error {
	plain, _ := json.Marshal(r)
	_, err := st.DB().ExecContext(ctx, `INSERT INTO provider_state (resource_key, kind, state, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (resource_key, kind) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
		key, StateKindInputs, seal(stateKey, key, plain), now)
	if err != nil {
		return fmt.Errorf("tofu: storing the inputs of %s: %w", key, err)
	}
	return nil
}

// deleteResource deletes a destroyed resource's state and record.
func deleteResource(ctx context.Context, st *store.Store, key string) error {
	_, err := st.DB().ExecContext(ctx, `DELETE FROM provider_state WHERE resource_key = ? AND kind IN (?, ?)`,
		key, StateKindTofu, StateKindInputs)
	if err != nil {
		return fmt.Errorf("tofu: deleting the state of %s: %w", key, err)
	}
	return nil
}

// listInstances returns the instances of the provider's records whose
// labels hold every label asked for. A record without an instance id is
// a create that was cut short, which may have left something behind: it
// is listed as pending, with no id, so reconciliation can show it.
func listInstances(ctx context.Context, st *store.Store, stateKey []byte, providerID string, labels map[string]string) ([]providers.Instance, error) {
	prefix := providers.StatePrefix(providerID)
	rows, err := st.ReadDB().QueryContext(ctx, `SELECT resource_key, state FROM provider_state
		WHERE kind = ? AND substr(resource_key, 1, ?) = ? ORDER BY resource_key`, StateKindInputs, len(prefix), prefix)
	if err != nil {
		return nil, fmt.Errorf("tofu: listing states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []providers.Instance{}
	for rows.Next() {
		var key string
		var data []byte
		if err := rows.Scan(&key, &data); err != nil {
			return nil, err
		}
		r, err := decodeRecord(stateKey, key, data)
		if err != nil {
			return nil, err
		}
		if !hasLabels(r.Labels, labels) {
			continue
		}
		state := providers.StateRunning
		switch {
		case r.InstanceID == "":
			state = providers.StatePending
		case r.power() == powerOff:
			state = providers.StateStopped
		}
		out = append(out, providers.Instance{InstanceID: r.InstanceID, State: state, Labels: orEmpty(r.Labels)})
	}
	return out, rows.Err()
}

func hasLabels(have, want map[string]string) bool {
	for k, v := range want {
		if got, ok := have[k]; !ok || got != v {
			return false
		}
	}
	return true
}
