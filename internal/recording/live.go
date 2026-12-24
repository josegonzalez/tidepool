package recording

import "github.com/josegonzalez/tidepool/internal/gateway"

var _ gateway.LiveTap = (*tap)(nil)

// LiveSession names the session for the gateway's live view (PRD
// §7.17.2): its id and its server owner's, once it started.
func (t *tap) LiveSession() (id, ownerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.started || t.ended {
		return "", ""
	}
	return t.sess.ID, t.owner
}

// Marker writes a join or a leave into the session's recording as a
// marker (§7.15.2); a session that isn't recorded, or has ended, takes
// none. A failed write ends the session as any other does.
func (t *tap) Marker(text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cast == nil || t.ended || t.failed {
		return nil
	}
	return t.check(t.cast.Marker(text))
}
