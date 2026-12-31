package tofu

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/script"
)

// The volume and snapshot modes (§7.3.2) are applies and destroys of the
// module's volume and snapshot folders, each volume and each snapshot
// with a state and a record of its own, keyed by the resource Tidepool
// names (volume:<id>, snapshot:<id>) as a server's is. A volume's record
// keeps its last inputs, so attach, detach and resize apply it again with
// one of them changed. regions and sizes run the catalog folder, which
// makes nothing, with no state.

// optional runs a mode beyond a server's own. A module.path module's
// tidepool.json is read before anything is made, so an unsupported mode
// is answered at once. A module.source module has to be fetched first;
// a call that fails before its tidepool.json can be read answers
// unsupported too, since support isn't known, and doesn't count against
// the provider's health.
func (r *Runner) optional(ctx context.Context, req providers.Request) (providers.Response, error) {
	folder := folderOf(req.Mode)
	source := r.decl.Module.Source != ""
	if !source {
		if err := r.supports(req, folder, r.decl.Module.Path, r.decl.Module.Strict, ""); err != nil {
			return providers.Response{}, err
		}
	}
	c, err := r.begin(ctx, req, nil)
	defer c.end()
	if err != nil {
		if source {
			return providers.Response{}, r.fail(req.Mode, providers.KindUnsupported, script.ExitUnsupported, c.logTail(),
				fmt.Errorf("%w: the module's %s couldn't be read: %w", providers.ErrUnsupported, ManifestFile, err))
		}
		return providers.Response{}, err
	}
	if source {
		if err := r.supports(req, folder, c.module, false, c.logTail()); err != nil {
			return providers.Response{}, err
		}
	}
	if folder == folderCatalog {
		return c.apply("", &record{Folder: folder, Vars: map[string]any{"tidepool_region": req.Region}})
	}
	key := req.StateKey()
	rec, err := loadRecord(ctx, r.opts.Store, r.opts.Key, key)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	rec, err = nextRecord(req, folder, rec)
	if err == nil && rec != nil {
		err = r.checkOwned(ctx, req)
	}
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	if rec == nil {
		// Nothing to do: deleting what is gone, or attaching again.
		return providers.Response{}, nil
	}
	return c.apply(key, rec)
}

// modes answers a server's own modes, which every module has, and those
// the module's tidepool.json lists. A module.source module is fetched
// first.
func (r *Runner) modes(ctx context.Context, req providers.Request) (providers.Response, error) {
	dir, strict, log := r.decl.Module.Path, r.decl.Module.Strict, ""
	if r.decl.Module.Source != "" {
		c, err := r.begin(ctx, req, nil)
		defer c.end()
		if err != nil {
			return providers.Response{}, err
		}
		dir, strict, log = c.module, false, c.logTail()
	}
	listed, err := readManifest(dir, strict)
	if err != nil {
		return providers.Response{}, r.fail(req.Mode, providers.KindStart, 0, log, err)
	}
	var out providers.ModesResult
	for _, m := range providers.Modes {
		if folderOf(m) == "" || listed[m] {
			out.Modes = append(out.Modes, m)
		}
	}
	return result(out), nil
}

// supports reads the module's tidepool.json in dir, and checks the call
// names a resource of the mode's kind. It returns the call's error when
// the call is answered here, unsupported or refused, and nil to go on.
func (r *Runner) supports(req providers.Request, folder, dir string, strict bool, log string) error {
	supported, err := readManifest(dir, strict)
	if err != nil {
		return r.fail(req.Mode, providers.KindStart, 0, log, err)
	}
	if !supported[req.Mode] {
		return r.fail(req.Mode, providers.KindUnsupported, script.ExitUnsupported, "", providers.ErrUnsupported)
	}
	if err := checkResource(req, folder); err != nil {
		return r.fail(req.Mode, providers.KindStart, 0, "", err)
	}
	return nil
}

// checkResource checks the call names a resource of its mode's kind:
// vm:<id> for a server's modes, volume:<id> and snapshot:<id> for the
// volume and snapshot folders', and none for the catalog's.
func checkResource(req providers.Request, folder string) error {
	if folder == folderCatalog {
		return nil
	}
	if req.Resource == "" || req.ProviderID == "" {
		return errors.New("the call names no resource")
	}
	kind := "vm:"
	if folder != "" {
		kind = folder + ":"
	}
	if id, ok := strings.CutPrefix(req.Resource, kind); !ok || id == "" {
		return fmt.Errorf("%s is for a %s<id> resource, not %s", req.Mode, kind, req.Resource)
	}
	return nil
}

// checkOwned checks the ids a call names, besides its own resource's,
// are ones this provider made: snapshot-create's volume,
// volume-from-snapshot's snapshot and volume-attach's instance. That
// they belong to the caller is the Service's to check.
func (r *Runner) checkOwned(ctx context.Context, req providers.Request) error {
	switch req.Mode {
	case providers.ModeSnapshotCreate:
		return r.mustOwn(ctx, req.ProviderID, folderVolume, req.Volume.ID)
	case providers.ModeVolumeFromSnapshot:
		return r.mustOwn(ctx, req.ProviderID, folderSnapshot, req.SnapshotID)
	case providers.ModeVolumeAttach:
		return r.mustOwn(ctx, req.ProviderID, "", req.InstanceID)
	}
	return nil
}

// mustOwn refuses an id that isn't one of the provider's records of the
// folder.
func (r *Runner) mustOwn(ctx context.Context, providerID, folder, id string) error {
	ok, err := madeByProvider(ctx, r.opts.Store, r.opts.Key, providerID, folder, id)
	if err != nil {
		return err
	}
	if !ok {
		what := "instance"
		if folder != "" {
			what = folder
		}
		return fmt.Errorf("the %s %q isn't one this provider made", what, id)
	}
	return nil
}

// nextRecord returns the record a volume or snapshot mode applies, from
// the resource's last one, or nil when there is nothing to do: a delete
// of what is gone, or an attach to the instance the volume is attached
// to.
func nextRecord(req providers.Request, folder string, rec *record) (*record, error) {
	if rec != nil && rec.Folder != folder {
		return nil, fmt.Errorf("the resource %s is %s, not a %s", req.Resource, what(rec.Folder), folder)
	}
	switch req.Mode {
	case providers.ModeVolumeCreate, providers.ModeVolumeFromSnapshot, providers.ModeSnapshotCreate:
		next, err := firstVars(req)
		if err != nil {
			return nil, err
		}
		prev := rec
		rec = &record{Folder: folder, Vars: next, Labels: orEmpty(req.Labels)}
		if prev != nil {
			// A retried create applies to what the last one made.
			rec.InstanceID = prev.InstanceID
		}
		return rec, nil
	case providers.ModeVolumeDelete, providers.ModeSnapshotDelete:
		return rec, nil
	}
	// Attach, detach and resize change what was made.
	switch {
	case rec == nil:
		return nil, errors.New("no volume was created for the resource")
	case rec.InstanceID == "":
		return nil, errors.New("the volume's creation didn't finish; delete it and create it again")
	}
	switch req.Mode {
	case providers.ModeVolumeAttach:
		if req.InstanceID == "" {
			return nil, errors.New("the call names no instance to attach the volume to")
		}
		switch on, _ := rec.Vars["tidepool_instance_id"].(string); on {
		case req.InstanceID:
			return nil, nil
		case "":
		default:
			return nil, fmt.Errorf("the volume is attached to %s; detach it first", on)
		}
		rec.Vars["tidepool_instance_id"] = req.InstanceID
	case providers.ModeVolumeDetach:
		if on, _ := rec.Vars["tidepool_instance_id"].(string); on != "" && req.InstanceID != "" && on != req.InstanceID {
			return nil, fmt.Errorf("the volume is attached to %s, not %s", on, req.InstanceID)
		}
		rec.Vars["tidepool_instance_id"] = ""
	case providers.ModeVolumeResize:
		if req.Volume == nil || req.Volume.SizeBytes <= 0 {
			return nil, errors.New("the call names no size to resize the volume to")
		}
		vol, _ := rec.Vars["tidepool_volume"].(map[string]any)
		if vol == nil {
			vol = map[string]any{}
		}
		vol["size_bytes"] = req.Volume.SizeBytes
		rec.Vars["tidepool_volume"] = vol
	}
	return rec, nil
}

// what names what a record's folder makes.
func what(folder string) string {
	if folder == "" {
		return "a server"
	}
	return "a " + folder
}

// firstVars returns the variables of a volume-create,
// volume-from-snapshot or snapshot-create request (§7.3.2).
func firstVars(req providers.Request) (map[string]any, error) {
	v := req.Volume
	if v == nil {
		v = &providers.Volume{}
	}
	vars := map[string]any{
		"tidepool_region": req.Region,
		"tidepool_labels": orEmpty(req.Labels),
	}
	if req.Mode == providers.ModeSnapshotCreate {
		if v.ID == "" {
			return nil, errors.New("the call names no volume to snapshot")
		}
		vars["tidepool_volume"] = map[string]any{"id": v.ID, "kind": v.Kind, "size_bytes": v.SizeBytes, "mount_path": v.MountPath}
		return vars, nil
	}
	snapshot := ""
	if req.Mode == providers.ModeVolumeFromSnapshot {
		if req.SnapshotID == "" {
			return nil, errors.New("the call names no snapshot to restore")
		}
		snapshot = req.SnapshotID
	}
	template, options := templateVars(req)
	vars["tidepool_volume"] = map[string]any{"kind": v.Kind, "size_bytes": v.SizeBytes, "mount_path": v.MountPath}
	vars["tidepool_template"] = template
	vars["tidepool_provider_options"] = options
	vars["tidepool_snapshot_id"] = snapshot
	vars["tidepool_instance_id"] = ""
	return vars, nil
}
