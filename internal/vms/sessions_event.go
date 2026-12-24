package vms

import "github.com/josegonzalez/tidepool/internal/events"

// StreamSessions is a server whose live sessions or join requests
// changed (§7.17.2): one went live or ended, someone joined or left, or
// a join request was asked or answered. Its data is a SessionsEvent, and
// it says only that something changed, for the server's page to read
// them again. Silent watches publish nothing.
const StreamSessions = "sessions"

// SessionsEvent is a StreamSessions's data.
type SessionsEvent struct {
	VMID string
}

// SessionsChanged publishes a StreamSessions event for the server vmID,
// for the gateway (gateway.Options.LiveChanged). It never blocks.
func (s *Service) SessionsChanged(vmID string) {
	s.feed.Hub().Publish(StreamSessions, SessionsEvent{VMID: vmID})
}

// StreamSessionsVM returns the server a StreamSessions event is about,
// and whether ev is one.
func StreamSessionsVM(ev events.Event) (string, bool) {
	d, ok := ev.Data.(SessionsEvent)
	return d.VMID, ok && ev.Type == StreamSessions
}
