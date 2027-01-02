package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// Volumes (§7.9.1-§7.9.4). A user's home volume is one per provider and
// region, and a data volume belongs to a server name, one per owner,
// name, provider and region. A create picks both in its transaction:
// it reuses the ones that exist and aren't attached to a live server,
// and records new ones as creating; each is attached to the server
// there, so two creates can't take the same volume. The create job has
// the provider make the new ones (volume-create) and passes every
// volume's id in its create request, which mounts them (§7.3.2); a pool
// claim attaches them to the running instance (volume-attach) instead.
// The agent's mounts step then gives each mount's root to the owner.
// Terminate detaches them (volume-detach, where the provider can) and,
// once the instance is gone, records them as available again; a failed
// server's cleanup does the same. Volumes are never deleted here.
//
// When the user's home volume is attached to another live server, the
// template's home.second_server decides: refuse fails the create naming
// that server, and fresh gives the new server an empty home of its own
// (a volume spec without an id, scratch space the provider removes with
// the instance). snapshot_copy needs snapshots (M8.5) and require_network
// another home mode, which template validation refuses with block.
//
// A provider that answers volume-create unsupported has no volumes: the
// server is made without any, its home and data on the instance's own
// disk, and the progress log says so.

// Volume kinds.
const (
	VolumeHome = "home"
	VolumeData = "data"
)

// Volume states.
const (
	VolumeCreating  = "creating"
	VolumeAvailable = "available"
	VolumeAttached  = "attached"
	VolumeAttaching = "attaching"
	VolumeDetaching = "detaching"
	VolumeResizing  = "resizing"
	// VolumeLost is a volume whose volume-create was called but whose
	// answer never came: the provider may have made it. It is kept, with
	// its provider state, for expiry and offboarding, and isn't counted
	// toward storage or used again.
	VolumeLost = "lost"
	// VolumeDeleting is a volume whose delete job is deleting it at the
	// provider (§7.29). It no longer holds its home or server name: a
	// create meanwhile makes a new one.
	VolumeDeleting = "deleting"
)

// liveVolume selects the volumes that hold the owner's home or a server
// name's data volume: not lost, not being deleted, and not a server's
// scratch copy.
const liveVolume = `o.state NOT IN ('lost', 'deleting') AND o.scratch = 0`

// How a server got its home (vms.home_mode).
const (
	// HomeVolume is the owner's home volume.
	HomeVolume = "volume"
	// HomeFresh is an empty home of the server's own, discarded at
	// terminate, as the owner's home volume was attached to another
	// server when it was created.
	HomeFresh = "fresh"
	// HomeCopy is a copy of the owner's home made from its latest
	// snapshot (snapshot_copy, §7.9.3), the server's own, never written
	// back and deleted at terminate.
	HomeCopy = "copy"
)

// MaxVolumeSize is the largest volume a user may ask for: 16 TiB, the
// largest block volume of the shipped clouds.
const MaxVolumeSize int64 = 16 << 40

// LabelVolume names a volume on the provider's resources (§7.1.4).
const LabelVolume = "tidepool.volume"

// Volume is a home or data volume.
type Volume struct {
	ID        string
	Kind      string
	OwnerID   string
	OwnerName string
	// VMName is the server name a data volume belongs to.
	VMName           string
	ProviderID       string
	Region           string
	ProviderVolumeID string
	SizeBytes        int64
	State            string
	// AttachedVMID is the server the volume is attached to, and
	// AttachedVMName its name.
	AttachedVMID   string
	AttachedVMName string
	LastDetachedAt time.Time
	// Error is the last failed change's, safe to show.
	Error string
	// Cost is the provider's last monthly estimate for the volume.
	Cost VolumeCost
	// SourceSnapshotID is the snapshot the volume is made from (§7.29),
	// "" for an empty one.
	SourceSnapshotID string
	// Scratch marks a snapshot_copy home: a server's own copy of the
	// owner's home, deleted at its terminate (§7.9.3).
	Scratch bool
	// seedCopy marks a planned home made from the template's seed
	// snapshot rather than a home of the owner's (seededAt).
	seedCopy bool
	// DeleteAfter is when an unattached data volume expires (§7.29),
	// zero for none.
	DeleteAfter time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// VolumeCost is a volume's estimated cost (§7.21.2).
type VolumeCost struct {
	MonthlyCents float64
	Known        bool
}

// VolumeInUseError is a create whose volume is attached to another
// live server, VMID, or, when Change is set, being changed (attaching,
// detaching or resizing) at the provider.
type VolumeInUseError struct {
	Kind   string
	VMID   string
	VMName string
	Change string
}

func (e *VolumeInUseError) Error() string { return "vms: " + e.Message() }

// Message says which server holds the volume, safe to show.
func (e *VolumeInUseError) Message() string {
	if e.VMID == "" {
		return fmt.Sprintf("your %s is %s; try again once that is done", volumeLabel(e.Kind), e.Change)
	}
	if e.Kind == VolumeHome {
		return fmt.Sprintf("your home volume is attached to your server %s; terminate it first, or use a template whose second-server home isn't refuse", e.VMName)
	}
	return fmt.Sprintf("the data volume is attached to your server %s; detach it or terminate that server first", e.VMName)
}

// ErrVolumeNotFound means there is no such volume, or the caller can't
// see it.
var ErrVolumeNotFound = errors.New("vms: no such volume")

const volumeColumns = `o.id, o.kind, o.owner_id, coalesce(u.username, ''), coalesce(o.vm_name, ''), o.provider_id, o.region,
	coalesce(o.provider_volume_id, ''), o.size_bytes, o.state, coalesce(o.attached_vm_id, ''), coalesce(a.name, ''),
	o.last_detached_at, coalesce(o.error, ''), o.monthly_cents, coalesce(o.source_snapshot_id, ''), o.scratch, o.delete_after,
	o.created_at, o.updated_at`

const volumeFrom = ` FROM volumes o LEFT JOIN users u ON u.id = o.owner_id LEFT JOIN vms a ON a.id = o.attached_vm_id`

func scanVolume(r scanner) (Volume, error) {
	var v Volume
	var detached, deleteAfter sql.NullTime
	var rate sql.NullFloat64
	if err := r.Scan(&v.ID, &v.Kind, &v.OwnerID, &v.OwnerName, &v.VMName, &v.ProviderID, &v.Region, &v.ProviderVolumeID,
		&v.SizeBytes, &v.State, &v.AttachedVMID, &v.AttachedVMName, &detached, &v.Error, &rate, &v.SourceSnapshotID, &v.Scratch,
		&deleteAfter, &v.CreatedAt, &v.UpdatedAt); err != nil {
		return Volume{}, err
	}
	v.LastDetachedAt, v.DeleteAfter = detached.Time, deleteAfter.Time
	v.Cost = VolumeCost{MonthlyCents: rate.Float64, Known: rate.Valid}
	return v, nil
}

func queryVolumes(ctx context.Context, q querier, where string, args ...any) ([]Volume, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+volumeColumns+volumeFrom+` WHERE `+where+` ORDER BY o.kind DESC, o.created_at, o.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("vms: reading volumes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Volume
	for rows.Next() {
		v, err := scanVolume(rows)
		if err != nil {
			return nil, fmt.Errorf("vms: reading volumes: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Volumes returns the owner's volumes, homes first, oldest first.
func (s *Service) Volumes(ctx context.Context, ownerID string) ([]Volume, error) {
	return queryVolumes(ctx, s.st.ReadDB(), `o.owner_id = ?`, ownerID)
}

// VMVolumes returns the volumes attached to the server.
func (s *Service) VMVolumes(ctx context.Context, vmID string) ([]Volume, error) {
	return queryVolumes(ctx, s.st.ReadDB(), `o.attached_vm_id = ?`, vmID)
}

// GetVolume returns the volume with the id.
func (s *Service) GetVolume(ctx context.Context, id string) (Volume, error) {
	return getVolume(ctx, s.st.ReadDB(), id)
}

func getVolume(ctx context.Context, q querier, id string) (Volume, error) {
	list, err := queryVolumes(ctx, q, `o.id = ?`, id)
	if err != nil {
		return Volume{}, err
	}
	if len(list) == 0 {
		return Volume{}, ErrVolumeNotFound
	}
	return list[0], nil
}

// Home is how a server got its home (§7.9.3): Mode is HomeVolume,
// HomeFresh or "" for none, and for HomeFresh HolderID and HolderName
// name the server that held the owner's home volume.
type Home struct {
	Mode       string
	HolderID   string
	HolderName string
}

// HomeOf returns how the server got its home. A fresh home names its
// holder only while the holder is live: once it is terminated, the home
// volume is free for the owner's next server.
func (s *Service) HomeOf(ctx context.Context, vmID string) (Home, error) {
	var h Home
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT v.home_mode, coalesce(h.id, ''), coalesce(h.name, '')
		FROM vms v LEFT JOIN vms h ON h.id = v.home_holder_vm_id AND h.state != 'terminated' WHERE v.id = ?`, vmID).
		Scan(&h.Mode, &h.HolderID, &h.HolderName)
	if errors.Is(err, sql.ErrNoRows) {
		return Home{}, ErrNotFound
	}
	return h, err
}

// volumeTarget is a volume's audit target.
func volumeTarget(v Volume) audit.Target {
	name := "home"
	if v.Kind == VolumeData {
		name = "data volume of " + v.VMName
	}
	return audit.Target{Type: "volume", ID: v.ID, Name: name + " in " + v.Region}
}

// volumeLabel is a volume's line in the progress log.
func volumeLabel(kind string) string {
	if kind == VolumeHome {
		return "home volume"
	}
	return "data volume"
}

// volumePlan is what a create's volumes will be: the home and data
// volumes it reuses (an ID that exists) or makes (no ID), and its home
// mode.
type volumePlan struct {
	// none is a create that gets no volumes: the provider has none.
	none bool
	home *Volume
	data *Volume
	// homeMode is HomeVolume, HomeFresh, HomeCopy or "".
	homeMode string
	holder   string
	// noCopy is set on a snapshot_copy home that fell back to a fresh
	// one, as the home volume had no snapshot yet.
	noCopy bool
	// newBytes is what the volumes it makes add to the owner's storage.
	newBytes int64
}

// planVolumesTx decides a create's volumes, in its transaction: the
// owner's home volume in the provider and region when the template's
// home mode is block, and the data volume of the server name there,
// dataSize (0 for the template's default) when it is new. A new data
// volume is restored from dataSnapshot, the user's own snapshot of a
// data volume, when one is given (cloning), and otherwise from the
// template's data_seed.snapshot (§7.29). A provider that answered
// volume-create unsupported gets none.
func (s *Service) planVolumesTx(ctx context.Context, tx *sql.Tx, owner, providerName, providerID, region, name string,
	set config.TemplateSettings, dataSize int64, dataSnapshot string) (volumePlan, error) {
	known, err := s.volumeMode(ctx, tx, providerName, providers.ModeVolumeCreate)
	if err != nil {
		return volumePlan{}, err
	}
	if known == modeUnsupported {
		if dataSnapshot != "" {
			return volumePlan{}, &InvalidError{Field: "data_snapshot", Problem: "the template's provider has no volumes"}
		}
		return volumePlan{none: true, homeMode: networkHomeMode(set)}, nil
	}
	// A provider that hasn't answered is planned volumes: its first
	// create asks it, and the storage quota counts them meanwhile.
	p := volumePlan{homeMode: networkHomeMode(set)}
	if dataSize == 0 {
		dataSize = int64(set.Data.Size)
	}
	if set.Home.Mode == "block" {
		if err := s.planHomeTx(ctx, tx, &p, owner, providerID, region, set); err != nil {
			return volumePlan{}, err
		}
	}
	data, holder, err := s.findVolumeTx(ctx, tx, `o.kind = 'data' AND o.owner_id = ? AND o.vm_name = ? AND o.provider_id = ? AND o.region = ? AND `+liveVolume,
		owner, name, providerID, region)
	if err != nil {
		return volumePlan{}, err
	}
	switch {
	case data == nil:
		p.data = &Volume{Kind: VolumeData, VMName: name, SizeBytes: dataSize}
		if err := s.planDataSourceTx(ctx, tx, p.data, owner, providerID, region, set, dataSnapshot); err != nil {
			return volumePlan{}, err
		}
		p.newBytes += p.data.SizeBytes
	case dataSnapshot != "":
		return volumePlan{}, &InvalidError{Field: "data_snapshot",
			Problem: "the server name already has a data volume in the region; delete it, or clone into a server of another name"}
	case holder != nil:
		return volumePlan{}, &VolumeInUseError{Kind: VolumeData, VMID: holder.ID, VMName: holder.Name, Change: holder.Change}
	default:
		p.data = data
	}
	return p, nil
}

// planHomeTx plans a block home: the owner's home volume in the provider
// and region, made when there is none, or, when another live server
// holds it, what the template's home.second_server gives: a refusal, a
// fresh home, or a copy from the home's latest snapshot.
func (s *Service) planHomeTx(ctx context.Context, tx *sql.Tx, p *volumePlan, owner, providerID, region string,
	set config.TemplateSettings) error {
	home, holder, err := s.findVolumeTx(ctx, tx, `o.kind = 'home' AND o.owner_id = ? AND o.provider_id = ? AND o.region = ? AND `+liveVolume,
		owner, providerID, region)
	if err != nil {
		return err
	}
	switch {
	case home == nil:
		p.home = &Volume{Kind: VolumeHome, SizeBytes: int64(set.Home.Size)}
		p.homeMode = HomeVolume
		if err := s.planHomeSeedTx(ctx, tx, p.home, owner, providerID, region, set); err != nil {
			return err
		}
		p.newBytes = p.home.SizeBytes
		return nil
	case holder == nil:
		p.home, p.homeMode = home, HomeVolume
		return nil
	case holder.ID == "" && home.State == VolumeCreating:
		// A restore is making the home (§7.29): there is no server to
		// name, nor a home to copy.
		return &VolumeStateError{Problem: "your home is being restored; try again once it is made"}
	case holder.ID == "":
		// A change to the unattached home: no server holds it.
		return &VolumeStateError{Problem: "your home volume is " + holder.Change + "; try again once it is done"}
	case set.Home.SecondServer == "refuse":
		return &VolumeInUseError{Kind: VolumeHome, VMID: holder.ID, VMName: holder.Name}
	}
	p.homeMode, p.holder = HomeFresh, holder.ID
	if set.Home.SecondServer != "snapshot_copy" {
		// fresh; require_network is refused with block by validation.
		return nil
	}
	snap, err := latestSnapshotTx(ctx, tx, home.ID)
	if err != nil {
		return err
	}
	if snap == nil {
		// No snapshot yet: a fresh home, and the log says why.
		p.noCopy = true
		return nil
	}
	size := max(int64(set.Home.Size), snap.SourceSizeBytes)
	p.home = &Volume{Kind: VolumeHome, SizeBytes: size, SourceSnapshotID: snap.ID, Scratch: true}
	p.homeMode, p.newBytes = HomeCopy, p.newBytes+size
	return nil
}

// planHomeSeedTx sets the snapshot a new home volume starts as in the
// volume seed mode (§7.9.2.1): the template's seed snapshot, an admin's
// snapshot of a home in the provider and region. The home is made at
// least the snapshot's source size. Without a seed snapshot (a template
// that allows user snapshots alone) the home starts empty, and users
// restore their own home snapshots into a home (§7.29).
func (s *Service) planHomeSeedTx(ctx context.Context, tx *sql.Tx, vol *Volume, owner, providerID, region string,
	set config.TemplateSettings) error {
	if set.HomeSeed.Mode != "volume" || set.HomeSeed.Snapshot == "" {
		return nil
	}
	snap, err := s.RestorableSnapshotTx(ctx, tx, set.HomeSeed.Snapshot, RestoreCheck{UserID: owner, ProviderID: providerID,
		Region: region, Kind: VolumeHome, AdminOwned: true, Field: "template", Seed: true})
	if err != nil {
		return err
	}
	vol.SourceSnapshotID, vol.SizeBytes, vol.seedCopy = snap.ID, max(vol.SizeBytes, snap.SourceSizeBytes), true
	return nil
}

// planDataSourceTx sets the snapshot a new data volume is restored from:
// dataSnapshot, which must be the owner's snapshot of a data volume in
// the provider and region, or else the template's seed snapshot, an
// admin's in the provider and region. The volume is made at least the
// snapshot's source size.
func (s *Service) planDataSourceTx(ctx context.Context, tx *sql.Tx, vol *Volume, owner, providerID, region string,
	set config.TemplateSettings, dataSnapshot string) error {
	check := RestoreCheck{UserID: owner, ProviderID: providerID, Region: region, Kind: VolumeData, Field: "data_snapshot"}
	id := dataSnapshot
	if id == "" {
		if id = set.DataSeed.Snapshot; id == "" {
			return nil
		}
		check = RestoreCheck{UserID: owner, ProviderID: providerID, Region: region, Kind: VolumeData, AdminOwned: true,
			Field: "template", Seed: true}
	}
	snap, err := s.RestorableSnapshotTx(ctx, tx, id, check)
	if err != nil {
		return err
	}
	vol.SourceSnapshotID, vol.SizeBytes = snap.ID, max(vol.SizeBytes, snap.SourceSizeBytes)
	return nil
}

// holderRef is what holds a volume: the live server it is attached to
// (ID and Name), or a change at the provider (Change), or both.
type holderRef struct{ ID, Name, Change string }

// findVolumeTx returns the volume where matches, and what holds it: the
// live server it is attached to, or a change being made to it.
func (s *Service) findVolumeTx(ctx context.Context, tx *sql.Tx, where string, args ...any) (*Volume, *holderRef, error) {
	list, err := queryVolumes(ctx, tx, where, args...)
	if err != nil || len(list) == 0 {
		return nil, nil, err
	}
	v := list[0]
	var h holderRef
	switch {
	case busy(v.State):
		h.Change = v.State
	case v.State == VolumeCreating && v.AttachedVMID == "":
		// A restore into a new volume is making it (§7.29).
		h.Change = "being restored from a snapshot"
	}
	if v.AttachedVMID != "" {
		var state string
		err = tx.QueryRowContext(ctx, `SELECT state FROM vms WHERE id = ?`, v.AttachedVMID).Scan(&state)
		switch {
		case errors.Is(err, sql.ErrNoRows) || state == string(StateTerminated):
		case err != nil:
			return nil, nil, err
		default:
			h.ID, h.Name = v.AttachedVMID, v.AttachedVMName
		}
	}
	if h == (holderRef{}) {
		return &v, nil, nil
	}
	return &v, &h, nil
}

// applyVolumesTx attaches the plan's volumes to the server v in the
// create's transaction, recording new ones as creating, and its home
// mode. Each volume it attaches is audited as volume.attach by the
// create's actor; a home that is fresh is noted in the progress log.
func (s *Service) applyVolumesTx(ctx context.Context, tx *sql.Tx, v VM, p volumePlan) error {
	if p.none {
		// A network home needs no volume (§7.9.6).
		if p.homeMode == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE vms SET home_mode = ? WHERE id = ?`, p.homeMode, v.ID)
		return err
	}
	now := s.clock.Now().UTC()
	for _, vol := range []*Volume{p.home, p.data} {
		if vol == nil {
			continue
		}
		if vol.ID == "" {
			vol.ID, vol.OwnerID, vol.ProviderID, vol.Region, vol.State = newID(), v.OwnerID, v.ProviderID, v.Region, VolumeCreating
			if _, err := tx.ExecContext(ctx, `INSERT INTO volumes (id, kind, owner_id, vm_name, provider_id, region, size_bytes,
				state, attached_vm_id, source_snapshot_id, scratch, seeded_at, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				vol.ID, vol.Kind, v.OwnerID, nullStr(vol.VMName), v.ProviderID, v.Region, vol.SizeBytes, VolumeCreating,
				v.ID, nullStr(vol.SourceSnapshotID), vol.Scratch, seededAt(*vol, now), now, now); err != nil {
				return err
			}
			if vol.SourceSnapshotID != "" {
				if err := s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("the %s is made from snapshot %s", volumeLabel(vol.Kind),
					vol.SourceSnapshotID)); err != nil {
					return err
				}
			}
		} else {
			state := VolumeAttached
			if vol.ProviderVolumeID == "" {
				state = VolumeCreating
			}
			// Attached, it no longer expires (§7.29).
			if _, err := tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = ?, state = ?, error = NULL, `+noExpiry+`,
				updated_at = ? WHERE id = ?`, v.ID, state, now, vol.ID); err != nil {
				return err
			}
			if vol.ProviderVolumeID == "" {
				// Never made: the create makes it, and audits that.
				continue
			}
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.attach", Target: volumeTarget(*vol),
				Details: map[string]any{"vm": v.ID, "vm_name": v.Name, "reason": "create"}}); err != nil {
				return err
			}
			if err := s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("the %s (%s) is reattached", volumeLabel(vol.Kind),
				config.FormatSize(vol.SizeBytes))); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET home_mode = ?, home_holder_vm_id = ? WHERE id = ?`,
		p.homeMode, nullStr(p.holder), v.ID); err != nil {
		return err
	}
	if p.homeMode == HomeFresh || p.homeMode == HomeCopy {
		var holder string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM vms WHERE id = ?`, p.holder).Scan(&holder); err != nil {
			return err
		}
		switch {
		case p.homeMode == HomeCopy:
			return s.eventTx(ctx, tx, v.ID, "volumes", "a copy of your home from its latest snapshot, never written back: "+
				"your home volume is on "+holder)
		case p.noCopy:
			return s.eventTx(ctx, tx, v.ID, "volumes", "a fresh home: your home volume is on "+holder+
				", and has no snapshot to copy yet")
		}
		return s.eventTx(ctx, tx, v.ID, "volumes", "a fresh home: your home volume is on "+holder)
	}
	return nil
}

// noExpiry clears a volume's expiry and its warnings (§7.29), as an
// UPDATE's SET clause.
const noExpiry = `delete_after = NULL, expiry_warned = NULL, expiry_warned_at = NULL`

// createVolumes has the provider make the server's volumes that are
// still creating, for its create (or claim), and records each one's id.
// It reports false when the provider has no volumes: the server's
// volumes are then released, the server gets none, and the progress log
// says so.
func (s *Service) createVolumes(ctx context.Context, v VM, set config.TemplateSettings) (bool, error) {
	vols, err := s.VMVolumes(ctx, v.ID)
	if err != nil {
		return false, err
	}
	for _, vol := range vols {
		if vol.State != VolumeCreating {
			continue
		}
		req := providers.Request{Mode: providers.ModeVolumeCreate, Region: v.Region,
			Labels: map[string]string{LabelInstallation: s.installation, LabelVolume: vol.ID},
			Template: &providers.Template{ID: v.TemplateID, Version: v.TemplateVersion, Image: set.Image, Size: set.Size,
				Arch: v.Arch, ProviderOptions: set.ProviderOptions},
			Volume: &providers.Volume{Kind: vol.Kind, SizeBytes: vol.SizeBytes, MountPath: s.mountPath(ctx, v, vol.Kind, set)}}
		if vol.SourceSnapshotID != "" {
			// Made from a snapshot (§7.29): the provider's id comes from
			// the snapshot's row, never from a request.
			snap, err := s.GetSnapshot(ctx, vol.SourceSnapshotID)
			if err != nil && !errors.Is(err, ErrSnapshotNotFound) {
				return false, err
			}
			if err != nil || snap.ProviderSnapshotID == "" || snap.State != SnapshotAvailable {
				return false, jobs.Permanent(jobs.Safe(fmt.Errorf("the snapshot %s the %s is made from is gone", vol.SourceSnapshotID,
					volumeLabel(vol.Kind))))
			}
			req.Mode, req.SnapshotID = providers.ModeVolumeFromSnapshot, snap.ProviderSnapshotID
		}
		resp, err := s.callMarked(ctx, "volumes", vol.ID, func(mark func(context.Context) error) (providers.Response, error) {
			return s.callOn(ctx, v, volumeResource(vol.ID), req, "", mark)
		})
		if req.Mode == providers.ModeVolumeFromSnapshot && errors.Is(err, providers.ErrUnsupported) {
			return false, jobs.Permanent(jobs.Safe(errors.New("the provider can't make a volume from a snapshot")))
		}
		if errors.Is(err, providers.ErrUnsupported) || err == nil {
			if name, nerr := s.providerName(ctx, v); nerr == nil {
				s.learnVolumeMode(ctx, name, providers.ModeVolumeCreate, err == nil)
			}
		}
		if errors.Is(err, providers.ErrUnsupported) {
			return false, s.noVolumes(ctx, v)
		}
		if err != nil {
			return false, err
		}
		var res providers.VolumeResult
		_ = resp.Decode(&res)
		if err := s.volumeMade(ctx, v, vol, res.VolumeID, resp); err != nil {
			return false, err
		}
	}
	return true, nil
}

// callMarked has call ask the provider to make the row of table, volumes or
// snapshots, with the mark that it may have made it: mark, which call runs
// right before it asks, sets the mark, and refuses a row that is no longer
// being made. The first call's mark is taken back when it is sure to have
// made nothing; an earlier call's stays.
func (s *Service) callMarked(ctx context.Context, table, id string,
	call func(mark func(context.Context) error) (providers.Response, error)) (providers.Response, error) {
	first := false
	resp, err := call(func(ctx context.Context) error {
		res, err := s.st.DB().ExecContext(ctx, `UPDATE `+table+` SET create_called_at = ? WHERE id = ? AND state = 'creating'
			AND create_called_at IS NULL`, s.clock.Now().UTC(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			first = true
			return nil
		}
		var making bool
		if err := s.st.DB().QueryRowContext(ctx, `SELECT count(*) > 0 FROM `+table+` WHERE id = ? AND state = 'creating'`,
			id).Scan(&making); err != nil {
			return err
		}
		if !making {
			return fmt.Errorf("the %s %s is no longer being made", strings.TrimSuffix(table, "s"), id)
		}
		return nil
	})
	if first && madeNothing(err) {
		if _, uerr := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE `+table+` SET create_called_at = NULL WHERE id = ?`,
			id); uerr != nil {
			return resp, uerr
		}
	}
	return resp, err
}

// unmadeTx reports whether the row of table is still being made, and
// whether it has callMarked's mark, so that the provider may have made it.
func unmadeTx(ctx context.Context, tx *sql.Tx, table, id string) (making, mayExist bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT count(*) > 0, count(create_called_at) > 0 FROM `+table+` WHERE id = ? AND state = 'creating'`,
		id).Scan(&making, &mayExist)
	return making, mayExist, err
}

// madeNothing reports whether a call that was to make a volume or snapshot
// failed with an answer that it is sure to have made nothing.
func madeNothing(err error) bool {
	perr, ok := errors.AsType[*providers.Error](err)
	return ok && perr.MadeNothing()
}

// supportUnknown reports whether a provider call failed before it was
// known whether the provider supports the mode.
func supportUnknown(err error) bool {
	perr, ok := errors.AsType[*providers.Error](err)
	return ok && perr.SupportUnknown
}

// volumeResource is a volume's provider resource (§7.3.2).
func volumeResource(id string) string { return "volume:" + id }

// volumeMade records the provider's id of a volume it made, and its
// rate, audited as volume.create by the system.
func (s *Service) volumeMade(ctx context.Context, v VM, vol Volume, providerID string, resp providers.Response) error {
	ctx = context.WithoutCancel(ctx)
	now := s.clock.Now().UTC()
	rate, known := s.volumeRate(vol, providerID, resp)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		var r any
		if known {
			r = rate
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET provider_volume_id = ?, state = 'attached', monthly_cents = ?,
			accrued_at = ?, updated_at = ? WHERE id = ?`, providerID, r, now, now, vol.ID); err != nil {
			return err
		}
		vol.ProviderVolumeID = providerID
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "volume.create", Target: volumeTarget(vol),
			Details: map[string]any{"kind": vol.Kind, "size": config.FormatSize(vol.SizeBytes), "provider_volume_id": providerID,
				"vm": v.ID, "vm_name": v.Name}}); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("%s %s made (%s)", volumeLabel(vol.Kind), providerID,
			config.FormatSize(vol.SizeBytes)))
	})
}

// noVolumes releases a server's volumes when its provider has none: the
// ones never made are deleted, one an earlier attempt may have made is
// kept as lost, a snapshot_copy home, the server's own, is deleted, made
// or not, and the server gets no home or data volume.
func (s *Service) noVolumes(ctx context.Context, v VM) error {
	ctx = context.WithoutCancel(ctx)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		vols, err := queryVolumes(ctx, tx, `o.attached_vm_id = ? AND (o.scratch = 1 OR o.provider_volume_id IS NULL)`, v.ID)
		if err != nil {
			return err
		}
		now := s.clock.Now().UTC()
		expires := now.Add(s.dataExpiry(ctx, v))
		for _, vol := range vols {
			if vol.Scratch {
				err = s.dropCopyTx(ctx, tx, v, vol)
			} else {
				err = s.dropUnmadeTx(ctx, tx, v, vol, now, expires)
			}
			if err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = NULL, state = 'available', updated_at = ?
			WHERE attached_vm_id = ?`, now, v.ID); err != nil {
			return err
		}
		// A network home isn't a volume, and stays (§7.9.6).
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET home_mode = CASE WHEN home_mode IN ('network', 'local') THEN home_mode ELSE '' END,
			home_holder_vm_id = NULL WHERE id = ?`, v.ID); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, v.ID, "volumes", "the provider has no volumes: the data, and a home that isn't a network home, "+
			"are on the server's own disk, and go when it is terminated")
	})
}

// mountPath is where a volume of kind is mounted on the server: the
// owner's home for a home, the template's data.mount_path for data.
func (s *Service) mountPath(ctx context.Context, v VM, kind string, set config.TemplateSettings) string {
	if kind == VolumeData {
		return set.Data.MountPath
	}
	return "/home/" + s.login(ctx, v)
}

// MountPaths are where the server's home and data volumes are mounted,
// by kind.
func (s *Service) MountPaths(ctx context.Context, v VM) (map[string]string, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return nil, err
	}
	return map[string]string{VolumeHome: s.mountPath(ctx, v, VolumeHome, set), VolumeData: s.mountPath(ctx, v, VolumeData, set)}, nil
}

// login is the owner's login on the server (§7.9.2).
func (s *Service) login(ctx context.Context, v VM) string {
	var username string
	var uid int
	// A server whose owner is gone has no account; the fallback names
	// no one.
	_ = s.st.ReadDB().QueryRowContext(ctx, `SELECT username, uid FROM users WHERE id = ?`, v.OwnerID).Scan(&username, &uid)
	return Login(username, uid)
}

// volumeSpecs are the volumes of the server's create request (§7.3.1):
// each of its volumes the provider made, by id, and a fresh home's
// scratch space without one.
func (s *Service) volumeSpecs(ctx context.Context, v VM, set config.TemplateSettings) ([]providers.Volume, error) {
	vols, err := s.VMVolumes(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	var out []providers.Volume
	for _, vol := range vols {
		if vol.ProviderVolumeID == "" {
			continue
		}
		out = append(out, providers.Volume{ID: vol.ProviderVolumeID, Kind: vol.Kind, SizeBytes: vol.SizeBytes,
			MountPath: s.mountPath(ctx, v, vol.Kind, set)})
	}
	home, err := s.HomeOf(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	if home.Mode == HomeFresh {
		out = append(out, providers.Volume{Kind: VolumeHome, SizeBytes: int64(set.Home.Size), MountPath: s.mountPath(ctx, v, VolumeHome, set)})
	}
	return out, nil
}

// detachVolumes has the provider detach the server's volumes before
// terminate destroys its instances (§7.4.5): the one it records and those
// of found, which list shows. They are stopped first, so that what the
// server wrote last is on the volumes. A provider that can't detach (the
// Docker example) releases them with the instance, which isn't stopped
// for it.
//
// While a stop or a detach fails no instance is destroyed: a provider may
// delete the volumes attached to one along with it.
func (s *Service) detachVolumes(ctx context.Context, v VM, found []string) error {
	vols, err := s.VMVolumes(ctx, v.ID)
	if err != nil {
		return err
	}
	vols = slices.DeleteFunc(vols, func(vol Volume) bool { return vol.ProviderVolumeID == "" })
	// What a create left without an id has nothing to detach from.
	var ids []string
	for _, id := range append([]string{v.InstanceID}, found...) {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(vols) == 0 || len(ids) == 0 {
		return nil
	}
	name, err := s.providerName(ctx, v)
	if err != nil {
		return err
	}
	known, err := s.volumeMode(ctx, s.st.ReadDB(), name, providers.ModeVolumeDetach)
	if err != nil {
		return err
	}
	// One that did detach is stopped whatever it lists: the last writes
	// are at stake.
	if known != modeSupported {
		listed, err := s.listedMode(ctx, v, providers.ModeVolumeDetach)
		if err != nil {
			return err
		}
		// Another server's detach may have taught more meanwhile, or the old
		// answer have run out.
		if known, err = s.volumeMode(ctx, s.st.ReadDB(), name, providers.ModeVolumeDetach); err != nil {
			return err
		}
		if known != modeSupported && listed != modeUnknown {
			known = listed
		}
	}
	d := detaching{provider: name, stops: known != modeUnsupported, gone: map[string]bool{}}
	if d.stops {
		for _, id := range ids {
			if d.gone[id], err = s.stopToDetach(ctx, v, id, slices.Contains(found, id)); err != nil {
				return err
			}
		}
	}
	for _, vol := range vols {
		// A provider may refuse to detach a volume from an instance while it
		// is attached to another: those that failed are tried again once
		// another one worked.
		for left := ids; len(left) > 0; {
			failed, err := s.detachFrom(ctx, v, vol, left, d)
			if err != nil && len(failed) == len(left) {
				return err
			}
			left = failed
		}
	}
	return nil
}

// detaching is how an attempt detaches a server's volumes.
type detaching struct {
	provider string
	// stops is unset when the instances weren't stopped first, as the
	// provider is thought not to detach volumes.
	stops bool
	// gone are the instances that are gone.
	gone map[string]bool
}

// errVolumeLeft is a detach of a volume that is no longer the server's.
var errVolumeLeft = errors.New("vms: the volume is no longer attached to the server")

// errDetaching has a job look again in a while, without counting the
// attempt.
var errDetaching = jobs.Defer("waiting for the owner's detach of a volume to end")

// detachFrom detaches the volume from each of the server's instances ids,
// and returns those it failed for, all of them when the provider's calls
// are held, with the first error. One that is gone never fails. A volume
// that left the server since it was read, as its owner's detach ended
// meanwhile, isn't detached: another server may have it, and a provider may
// detach by the volume alone. An attach to that one is at the provider only
// after this call, as both hold the volume's resource.
//
// Nor is one that its owner is detaching: that detach may have ended at the
// provider and not be recorded yet, and once it is a create could take the
// volume while this call is under way, as it doesn't hold the volume's
// resource. The job waits for it. A state that the owner's detach left
// behind, as when the database failed, holds nothing up (s.detaching).
func (s *Service) detachFrom(ctx context.Context, v VM, vol Volume, ids []string, d detaching) (failed []string, first error) {
	for _, id := range ids {
		req := providers.Request{Mode: providers.ModeVolumeDetach, Region: v.Region, InstanceID: id,
			Volume: &providers.Volume{ID: vol.ProviderVolumeID, Kind: vol.Kind, SizeBytes: vol.SizeBytes}}
		_, err := s.callOn(ctx, v, volumeResource(vol.ID), req, "", func(ctx context.Context) error {
			// Before the read, which shows what a detach that ended recorded.
			_, owners := s.detaching.Load(vol.ID)
			cur, err := s.GetVolume(ctx, vol.ID)
			if errors.Is(err, ErrVolumeNotFound) || err == nil && cur.AttachedVMID != v.ID {
				return errVolumeLeft
			}
			if owners && err == nil && cur.State == VolumeDetaching {
				return errDetaching
			}
			return err
		})
		if errors.Is(err, errVolumeLeft) {
			return nil, nil
		}
		if errors.Is(err, errDetaching) {
			return ids, err
		}
		if _, held := jobs.IsHold(err); held {
			return ids, err
		}
		unsupported := errors.Is(err, providers.ErrUnsupported)
		// One that failed may have the mode, whatever it lists: the next
		// attempt stops first. One cut short with the job, or from before
		// the mode's support was known, says nothing.
		if err == nil || unsupported || ctx.Err() == nil && !supportUnknown(err) {
			s.learnVolumeMode(ctx, d.provider, providers.ModeVolumeDetach, !unsupported)
		}
		switch {
		case unsupported:
		case err == nil:
			s.detachedUnstopped(ctx, v, vol, id, d)
		case d.gone[id]:
			// It was asked all the same, so that the provider's own record
			// doesn't keep the volume attached.
			s.event(ctx, v.ID, "volumes", fmt.Sprintf("the provider couldn't detach the %s from %s, which is gone; going on",
				volumeLabel(vol.Kind), instanceName(id)))
		default:
			failed = append(failed, id)
			if first == nil {
				first = err
			}
		}
	}
	return failed, first
}

// detachedUnstopped says in the progress log that the volume was detached
// from the instance id while it ran, when the provider was thought not to
// detach volumes and so wasn't asked to stop it.
func (s *Service) detachedUnstopped(ctx context.Context, v VM, vol Volume, id string, d detaching) {
	if d.stops {
		return
	}
	v.InstanceID = id
	if state, err := s.instanceState(ctx, v); err == nil && (state == providers.StateStopped || state == providers.StateGone) {
		return
	}
	s.event(ctx, v.ID, "volumes", fmt.Sprintf("the %s was detached while %s ran, as the provider had said that it can't detach volumes; "+
		"what the server wrote last may be lost", volumeLabel(vol.Kind), instanceName(id)))
}

// errDetachGoneOnce has a terminate look again in a while, without
// counting the attempt.
var errDetachGoneOnce = jobs.Defer("the provider says the instance is gone, but it had volumes attached; looking again")

// errStillRuns is a terminate whose instance the provider doesn't report
// as stopped yet, tried again later.
var errStillRuns = jobs.Safe(errors.New("the provider doesn't report the instance as stopped, so its volumes stay attached; " +
	"checking again later"))

// goneKey is the key of a server's instance in goneDetach.
func goneKey(v VM, id string) string { return v.ID + " " + id }

// goneFor is how long an answer that an instance is gone counts toward
// the second one.
const goneFor = 10 * time.Minute

// goneTwice notes that the provider said at answered that the server's
// instance id is gone, and reports whether it said so before: at least
// jobs.DeferWait earlier, as a provider that fails for a moment may say so
// again and again, and at most goneFor.
func (s *Service) goneTwice(v VM, id string, answered time.Time) bool {
	first, before := s.goneDetach.LoadOrStore(goneKey(v, id), answered)
	if !before {
		return false
	}
	ago := answered.Sub(first.(time.Time))
	if ago > goneFor {
		s.goneDetach.Store(goneKey(v, id), answered)
	}
	return ago >= jobs.DeferWait && ago <= goneFor
}

// forgetGone forgets which of the server's instances were found gone.
func (s *Service) forgetGone(v VM) {
	s.goneDetach.Range(func(k, _ any) bool {
		if strings.HasPrefix(k.(string), goneKey(v, "")) {
			s.goneDetach.Delete(k)
		}
		return true
	})
}

// stopToDetach has the provider stop the server's instance id, unless
// status says that it is stopped, and checks that it is: a stop may
// return before the machine is off. With a provider that can't stop one
// the volumes are detached while it runs, as the progress log says.
//
// It reports an instance that is gone, which leaves nothing to detach
// from. As a status that is wrong would cost the volumes, one is gone only
// when two attempts in a row find it so (goneTwice), and list, where the
// provider has it, doesn't show it, which listed says.
func (s *Service) stopToDetach(ctx context.Context, v VM, id string, listed bool) (gone bool, err error) {
	in := v
	in.InstanceID = id
	state, err := s.instanceState(ctx, in)
	if err == nil && state != providers.StateStopped && state != providers.StateGone {
		s.event(ctx, v.ID, "volumes", "stopping "+instanceName(id)+" before its volumes are detached")
		var left State
		if left, _, err = s.stopInstance(ctx, in); err == nil && left != StateStopped {
			s.goneDetach.Delete(goneKey(v, id))
			s.event(ctx, v.ID, "volumes", "the provider can't stop "+instanceName(id)+", so its volumes are detached while it runs; "+
				"what the server wrote last may be lost")
			return false, nil
		}
		if err == nil {
			state, err = s.instanceState(ctx, in)
		}
	}
	if err == nil && state == providers.StateGone && !listed {
		if !s.goneTwice(v, id, s.clock.Now()) {
			return false, errDetachGoneOnce
		}
		s.event(ctx, v.ID, "volumes", instanceName(id)+" is gone, so its volumes need no detach")
		return true, nil
	}
	s.goneDetach.Delete(goneKey(v, id))
	switch {
	case err != nil:
		return false, err
	case state == providers.StateStopped:
		return false, nil
	case state == providers.StateGone:
		state = "gone, but still lists it"
	}
	s.event(ctx, v.ID, "volumes", "the provider reports "+instanceName(id)+" as "+state+
		"; its volumes are detached once it is stopped")
	return false, errStillRuns
}

// instanceState asks the provider for the state of the server's
// instance.
func (s *Service) instanceState(ctx context.Context, v VM) (string, error) {
	resp, err := s.call(ctx, v, providers.Request{Mode: providers.ModeStatus, InstanceID: v.InstanceID, Region: v.Region}, "")
	if err != nil {
		return "", err
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	return st.State, nil
}

// releaseVolumesTx records the server's volumes as no longer attached,
// once its instance is gone, each audited as volume.detach by the
// system with reason. Volumes never made are dropped: they hold no data,
// and would count against the storage quota. A volume being changed
// keeps its state; the change records its outcome (finish). A data
// volume expires the template's data.expiry from now (§7.29), and a
// snapshot_copy home, the server's own, is deleted.
func (s *Service) releaseVolumesTx(ctx context.Context, tx *sql.Tx, v VM, reason string) error {
	vols, err := queryVolumes(ctx, tx, `o.attached_vm_id = ?`, v.ID)
	if err != nil {
		return err
	}
	now := s.clock.Now().UTC()
	expires := now.Add(s.dataExpiry(ctx, v))
	for _, vol := range vols {
		if vol.Scratch {
			if err := s.dropCopyTx(ctx, tx, v, vol); err != nil {
				return err
			}
			continue
		}
		if vol.ProviderVolumeID == "" {
			if err := s.dropUnmadeTx(ctx, tx, v, vol, now, expires); err != nil {
				return err
			}
			continue
		}
		state := VolumeAvailable
		if busy(vol.State) {
			state = vol.State
		}
		if _, err := tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = NULL, state = ?, last_detached_at = ?, updated_at = ?,
			expiry_warned = NULL, expiry_warned_at = NULL, delete_after = CASE kind WHEN 'data' THEN ? END WHERE id = ?`,
			state, now, now, expires, vol.ID); err != nil {
			return err
		}
		if err := s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "volume.detach",
			Target: volumeTarget(vol), Details: map[string]any{"vm": v.ID, "vm_name": v.Name, "reason": reason}}); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("the %s is detached and kept", volumeLabel(vol.Kind))); err != nil {
			return err
		}
	}
	return nil
}

// dropUnmadeTx releases a volume of the server the provider never
// reported making: one never asked for is deleted, and one whose
// volume-create was called is kept as lost, with its provider state, as
// the provider may have made it before its answer was lost.
func (s *Service) dropUnmadeTx(ctx context.Context, tx *sql.Tx, v VM, vol Volume, now, expires time.Time) error {
	var called sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT create_called_at FROM volumes WHERE id = ?`, vol.ID).Scan(&called); err != nil {
		return err
	}
	if !called.Valid {
		if _, err := tx.ExecContext(ctx, `DELETE FROM volumes WHERE id = ?`, vol.ID); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("the %s was never made; it is dropped", volumeLabel(vol.Kind)))
	}
	// A lost data volume expires as any other, which deletes whatever the
	// provider made.
	if _, err := tx.ExecContext(ctx, `UPDATE volumes SET attached_vm_id = NULL, state = ?, error = ?, last_detached_at = ?, updated_at = ?,
		delete_after = CASE kind WHEN 'data' THEN ? END WHERE id = ?`, VolumeLost, ErrorVolumeLost, now, now, expires, vol.ID); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, v.ID, "volumes", fmt.Sprintf("the provider didn't say whether it made the %s; "+
		"it is kept as lost", volumeLabel(vol.Kind)))
}

// ErrorVolumeLost is a lost volume's error.
const ErrorVolumeLost = "the provider was asked to make it, but failed or didn't answer; it may exist at the provider, or not. Deleting it deletes what is there"

// volumeRate is the monthly rate the provider's estimate gives the
// volume, keyed by its provider id or its kind, or the estimate's only
// rate; known is false when it gives none.
func (s *Service) volumeRate(vol Volume, providerID string, resp providers.Response) (float64, bool) {
	if resp.CostProblem != "" {
		s.log.Warn("vms: ignoring the provider's cost estimate", "volume", vol.ID, "problem", resp.CostProblem)
	}
	if resp.CostEstimate == nil {
		return 0, false
	}
	rates := resp.CostEstimate.MonthlyCents
	for _, key := range []string{providerID, vol.Kind} {
		if r, ok := rates[key]; ok && key != "" {
			return r, true
		}
	}
	if len(rates) == 1 {
		for _, r := range rates {
			return r, true
		}
	}
	return 0, false
}

// setVolumeRateTx records a new monthly rate for the volume, closing its
// open cost period at the old one first.
func (s *Service) setVolumeRateTx(ctx context.Context, tx *sql.Tx, id string, rate float64, now time.Time) error {
	if err := s.closeVolumePeriodTx(ctx, tx, id, now); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE volumes SET monthly_cents = ?, accrued_at = ? WHERE id = ?`, rate, now, id)
	return err
}

// closeVolumePeriodTx writes the volume's open cost period, from
// accrued_at to now, into the ledger at its monthly rate (over
// HoursPerMonth hours), split at UTC month boundaries, billed to its
// owner. A volume without a rate accrues nothing.
func (s *Service) closeVolumePeriodTx(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	var owner string
	var from sql.NullTime
	var rate sql.NullFloat64
	if err := tx.QueryRowContext(ctx, `SELECT owner_id, accrued_at, monthly_cents FROM volumes WHERE id = ?`, id).
		Scan(&owner, &from, &rate); err != nil {
		return err
	}
	if !from.Valid || !rate.Valid {
		return nil
	}
	hourly := rate.Float64 / HoursPerMonth
	return s.ledgerTx(ctx, tx, ledgerRow{volumeID: id, billed: owner, rate: sql.NullFloat64{Float64: hourly, Valid: true}},
		from.Time, now)
}

// setVolumeRates records the monthly rates a server create's estimate
// gives its volumes, keyed by their provider ids. A volume without one
// keeps its last.
func (s *Service) setVolumeRates(ctx context.Context, vmID string, resp providers.Response) {
	if resp.CostEstimate == nil || len(resp.CostEstimate.MonthlyCents) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx)
	vols, err := s.VMVolumes(ctx, vmID)
	if err == nil {
		err = s.st.Tx(ctx, func(tx *sql.Tx) error {
			now := s.clock.Now().UTC()
			for _, vol := range vols {
				rate, ok := resp.CostEstimate.MonthlyCents[vol.ProviderVolumeID]
				if !ok || vol.ProviderVolumeID == "" || (vol.Cost.Known && vol.Cost.MonthlyCents == rate) {
					continue
				}
				if err := s.setVolumeRateTx(ctx, tx, vol.ID, rate, now); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err != nil {
		s.log.Error("vms: recording the provider's volume estimates", "vm", vmID, "error", err.Error())
	}
}
