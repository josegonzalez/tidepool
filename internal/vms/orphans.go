package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// The resolutions of drift reconciliation finds (§7.1.4, §7.34.3): an
// admin adopts an instance no server records, and removes or re-links
// a server whose instance the provider no longer lists. Destroying an
// orphan instance is internal/reconcile's, as it is no server's.

// AdoptRequest is an orphan instance to make a server for.
type AdoptRequest struct {
	// ProviderID is the provider that lists the instance, InstanceID its
	// id there and Running whether it reports it running (else stopped).
	ProviderID string
	InstanceID string
	Running    bool
	// LabelVM is the instance's tidepool.vm label: the new server keeps
	// that id when no server has it, so the instance's labels still name
	// it. Earlier certificates and join tokens for the id are revoked.
	LabelVM string
	// Owner is a username or user id, Template a template's id or name,
	// and Name and Region the new server's; the region must be one the
	// template allows, its first when empty.
	Owner    string
	Template string
	Name     string
	Region   string
}

// adoptStates are the server states an adopted instance's provider state
// gives: a running instance waits in bootstrapping for an agent that
// joins afresh.
var adoptStates = map[bool]State{true: StateBootstrapping, false: StateStopped}

// Adopt records a server for an instance its provider lists with the
// installation's label but no server records, under the owner, template,
// name and region the admin picks. Audited as vm.adopt.
func (s *Service) Adopt(ctx context.Context, req AdoptRequest) (VM, error) {
	if req.InstanceID == "" {
		return VM{}, &InvalidError{Field: "instance_id", Problem: "the instance has no id to adopt"}
	}
	if !ValidName(req.Name) {
		return VM{}, &InvalidError{Field: "name",
			Problem: "must be at most 32 lowercase letters, digits and hyphens, starting with a letter or digit, not ending with a hyphen and not shaped like a server id"}
	}
	tpl, err := s.tpls.Find(ctx, req.Template)
	if errors.Is(err, templates.ErrNotFound) || (err == nil && tpl.HiddenByConfig) {
		return VM{}, &InvalidError{Field: "template", Problem: "no template has that name"}
	}
	if err != nil {
		return VM{}, err
	}
	if len(tpl.Problems) > 0 {
		return VM{}, &InvalidError{Field: "template", Problem: "the template can't be used: " + strings.Join(tpl.Problems, "; ")}
	}
	if pid, err := s.provs.ID(ctx, tpl.Settings.Provider); err != nil || pid != req.ProviderID {
		return VM{}, &InvalidError{Field: "template", Problem: "the template doesn't use the instance's provider"}
	}
	region := req.Region
	switch {
	case region == "" && len(tpl.Settings.Regions) > 0:
		region = tpl.Settings.Regions[0]
	case region != "" && !slices.Contains(tpl.Settings.Regions, region):
		return VM{}, &InvalidError{Field: "region", Problem: "the template doesn't allow the region"}
	}
	// The label's id is kept only after every join token and certificate
	// issued for it is revoked, so an agent of another instance, such as
	// the one a restored database remembers, can't take the server over:
	// its agent has to join afresh.
	keep := ""
	if idRE.MatchString(req.LabelVM) {
		var n int
		if err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE id = ?`, req.LabelVM).Scan(&n); err != nil {
			return VM{}, err
		}
		if n == 0 {
			if _, _, err := s.enroll.RevokeServer(ctx, req.LabelVM); err != nil {
				return VM{}, err
			}
			keep = req.LabelVM
		}
	}
	now := s.clock.Now().UTC()
	v := VM{TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateVersion: tpl.Version, ProviderID: req.ProviderID,
		Region: region, Arch: tpl.Settings.Arch, State: adoptStates[req.Running], InstanceID: req.InstanceID, Name: req.Name,
		CreatedAt: now, UpdatedAt: now}
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		err := tx.QueryRowContext(ctx, `SELECT id, username FROM users WHERE (id = ? OR username = ?) AND disabled_at IS NULL
			ORDER BY id = ? DESC LIMIT 1`, req.Owner, req.Owner, req.Owner).Scan(&v.OwnerID, &v.OwnerName)
		if errors.Is(err, sql.ErrNoRows) {
			return &InvalidError{Field: "owner", Problem: "no enabled user has that username"}
		}
		if err != nil {
			return err
		}
		if taken, err := nameTaken(ctx, tx, v.OwnerID, v.Name); err != nil {
			return err
		} else if taken {
			return ErrNameTaken
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE provider_id = ? AND instance_id = ? AND state != 'terminated'`,
			v.ProviderID, v.InstanceID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrState
		}
		// A server made with the kept id since it was checked fails the
		// insert, as ids are the primary key.
		v.ID = keep
		if v.ID == "" {
			v.ID = newID()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id,
			region, arch, state, instance_id, created_at, updated_at)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.ID, v.OwnerID, v.Name, v.TemplateID, v.TemplateVersion, v.ProviderID, v.Region, v.Arch, v.State, v.InstanceID,
			now, now); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "adopt", "instance "+v.InstanceID+" adopted; "+string(v.State)); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.adopt", Target: target(v), Details: map[string]any{
			"owner": v.OwnerName, "template": tpl.Name, "template_version": tpl.Version, "region": region,
			"instance_id": v.InstanceID, "state": string(v.State)}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "vm.adopt", fmt.Sprintf("adopted instance %s  %s v%d", v.InstanceID, tpl.Name, tpl.Version)))
	})
	if err != nil {
		return VM{}, err
	}
	return v, nil
}

// orphanStates are the states of a server reconciliation can find
// without its instance: those that have one and aren't being made or
// destroyed.
var orphanStates = []State{StateBootstrapping, StateRunning, StateStopping, StateStopped, StateFailed}

// OrphanState reports whether a server in st that records an instance
// can be an orphan row: one whose instance the provider no longer
// lists.
func OrphanState(st State) bool { return slices.Contains(orphanStates, st) }

// RemoveOrphan marks terminated a server whose instance the provider no
// longer lists, without calling the provider: its pending jobs are
// cancelled, its join tokens and certificates revoked and its provider
// state deleted. The row is kept for the record. Audited as vm.remove.
func (s *Service) RemoveOrphan(ctx context.Context, id string) (VM, error) {
	const reason = "removed: the provider no longer lists its instance"
	v, err := s.transitionErr(ctx, id, orphanStates, StateTerminated, reason, "vm.remove")
	if err != nil {
		return VM{}, err
	}
	if err := s.cancelPending(ctx, v.ID, ""); err != nil {
		s.log.Error("vms: cancelling a removed server's jobs", "vm", v.ID, "error", err.Error())
	}
	if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
		return v, err
	}
	if name, err := s.providerName(ctx, v); err == nil {
		if err := s.provs.DeleteState(ctx, name, resource(v)); err != nil {
			return v, err
		}
	}
	return v, nil
}

// transitionErr is transition with the error the new state records, and
// no job.
func (s *Service) transitionErr(ctx context.Context, id string, from []State, to State, errMsg, action string) (VM, error) {
	var v VM
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if !slices.Contains(from, v.State) || v.InstanceID == "" {
			return ErrState
		}
		if v, err = s.setStateTx(ctx, tx, v, to, errMsg); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: target(v),
			Details: map[string]any{"instance_id": v.InstanceID}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "vm."+string(to), string(to)+": "+errMsg))
	})
	return v, err
}

// Relink points a server whose instance the provider no longer lists at
// another instance of its provider, which no other server records. The
// server keeps its state. Audited as vm.relink, with the instance before
// and after.
func (s *Service) Relink(ctx context.Context, id, instanceID string) (VM, error) {
	if instanceID == "" {
		return VM{}, &InvalidError{Field: "instance_id", Problem: "is required"}
	}
	var v VM
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if !OrphanState(v.State) || v.InstanceID == "" {
			return ErrState
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE provider_id = ? AND instance_id = ? AND state != 'terminated'`,
			v.ProviderID, instanceID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &InvalidError{Field: "instance_id", Problem: "another server records that instance"}
		}
		before := v.InstanceID
		v.InstanceID, v.UpdatedAt = instanceID, s.clock.Now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET instance_id = ?, addresses = NULL, updated_at = ? WHERE id = ?`,
			instanceID, v.UpdatedAt, v.ID); err != nil {
			return err
		}
		v.Addresses = providers.Addresses{}
		if err := s.eventTx(ctx, tx, v.ID, "relink", "instance "+before+" replaced by "+instanceID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.relink", Target: target(v),
			Before: map[string]any{"instance_id": before}, After: map[string]any{"instance_id": instanceID}}); err != nil {
			return err
		}
		return record(s.entry(ctx, v, "vm.relink", "re-linked to instance "+instanceID))
	})
	if err != nil {
		return VM{}, err
	}
	return v, nil
}
