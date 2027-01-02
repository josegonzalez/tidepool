package ui

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

// The sync home card (PRD §7.9.5): a sync home server's page says
// whether it holds the home's write lease or restored it read-only,
// which server holds the lease, when the home was last restored and
// pushed, its size in object storage, and its last error, or why a
// terminate put it back.

// refusedSync is the refused action of a terminate that would lose a
// sync home's unpushed changes.
const refusedSync = "sync_unpushed"

// refusedHome is the refused action of a start whose owner's sync home is
// being restored, moved or deleted.
const refusedHome = "home_busy"

// syncView is the server page's sync home card.
type syncView struct {
	// Role is how the server uses its home.
	Role string
	// Holds says this server holds the write lease; otherwise Holder
	// and HolderHref name the server that does, if any.
	Holds      bool
	Holder     string
	HolderHref string
	LeaseSince *timeText
	Unpushed   bool
	RestoredAt *timeText
	PushedAt   *timeText
	// HomePushed is the home's last push, by HomePushedBy.
	HomePushed   *timeText
	HomePushedBy string
	Size         string
	Error        string
	Attention    string
	// Copy is a snapshot_copy reader's message (§7.9.3), and Snapshots
	// the size of the home's snapshots.
	Copy      string
	Snapshots string
	// CanSnapshot offers a snapshot of the home: the viewer's own.
	CanSnapshot bool
	// Back is the server page, where the snapshot returns.
	Back string
}

// syncRoles says how a server uses its sync home, by its role.
var syncRoles = map[string]string{
	vms.SyncWriter: "holds the write lease: it pushes the home every push interval and when it stops",
	vms.SyncReader: "restored the home read-only: another server held the write lease, so its changes aren't pushed",
	"":             "hasn't restored the home yet",
}

// timePtr is t as the page shows it, nil for the zero time.
func timePtr(t time.Time) *timeText {
	if t.IsZero() {
		return nil
	}
	v := timeOf(t)
	return &v
}

// syncCard returns the server's sync home card, nil when its home isn't
// a sync home.
func (u *UI) syncCard(ctx context.Context, v vms.VM) (*syncView, error) {
	st, err := u.vms.SyncStatusOf(ctx, v)
	if errors.Is(err, vms.ErrNotSync) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := &syncView{Role: syncRoles[st.Role], Holds: st.HolderID == v.ID, Holder: st.HolderName, LeaseSince: timePtr(st.LeaseSince),
		Unpushed: st.Unpushed, RestoredAt: timePtr(st.RestoredAt), PushedAt: timePtr(st.PushedAt), HomePushed: timePtr(st.HomePushedAt),
		HomePushedBy: st.HomePushedBy, Size: vmsapi.HumanSize(st.Bytes), Error: st.Error, Attention: st.Attention,
		Copy: st.Copy, Snapshots: vmsapi.HumanSize(st.SnapshotBytes), Back: serversPage + "/" + url.PathEscape(v.ID)}
	if p := auth.FromContext(ctx); p != nil && p.User.ID == v.OwnerID && (p.Method != auth.MethodToken || len(p.Servers) == 0) {
		out.CanSnapshot = st.Bytes > 0
	}
	if st.HolderID != "" && !out.Holds {
		out.HolderHref = serversPage + "/" + url.PathEscape(st.HolderID)
	}
	return out, nil
}
