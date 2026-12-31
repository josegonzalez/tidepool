package providers

import (
	"errors"
	"fmt"
)

// CheckResult checks that a response's result has the shape its mode's
// result needs: the fields Tidepool relies on are set, and nothing is
// there that the mode's result doesn't have.
func CheckResult(mode Mode, resp Response) error {
	switch mode {
	case ModeCreate:
		var r CreateResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		if r.InstanceID == "" {
			return errors.New("the result has no instance_id")
		}
	case ModeStart:
		var r StartResult
		return resp.Decode(&r)
	case ModeStatus:
		var r StatusResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		if !validState(r.State) {
			return fmt.Errorf("the result's state %q isn't one of %s, %s, %s or %s", r.State, StatePending, StateRunning, StateStopped, StateGone)
		}
	case ModeList:
		var r ListResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		for i, in := range r.Instances {
			// A pending instance may have no id yet: one whose creation
			// was cut short before it reported one.
			if (in.InstanceID == "" && in.State != StatePending) || !validState(in.State) {
				return fmt.Errorf("the result's instances[%d] needs an instance_id and a state", i)
			}
		}
	case ModeVolumeCreate, ModeVolumeFromSnapshot:
		var r VolumeResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		if r.VolumeID == "" {
			return errors.New("the result has no volume_id")
		}
	case ModeSnapshotCreate:
		var r SnapshotResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		if r.SnapshotID == "" {
			return errors.New("the result has no snapshot_id")
		}
		if r.SizeBytes < 0 {
			return errors.New("the result's size_bytes must not be negative")
		}
	case ModeRegions:
		var r RegionsResult
		return resp.Decode(&r)
	case ModeSizes:
		var r SizesResult
		return resp.Decode(&r)
	case ModeModes:
		var r ModesResult
		if err := resp.Decode(&r); err != nil {
			return err
		}
		if len(r.Modes) == 0 {
			// Such as a script that answers modes it doesn't know with
			// nothing, instead of exit 64.
			return errors.New("the result lists no modes")
		}
		for _, m := range r.Modes {
			// A misspelled mode mustn't read as one that isn't supported.
			if !m.Valid() {
				return fmt.Errorf("the result's modes has %q, which isn't a mode", m)
			}
		}
	default:
		var r struct{}
		return resp.Decode(&r)
	}
	return nil
}

func validState(s string) bool {
	return s == StateRunning || s == StateStopped || s == StatePending || s == StateGone
}
