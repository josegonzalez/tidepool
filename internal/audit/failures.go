package audit

import (
	"net/netip"
	"sort"
	"time"
)

// Failure flood controls (Logpond §7.15): identical failures merge inside
// a window, and at most maxWindows windows are open. Each source (an
// authenticated actor, or the client address of an anonymous request, an
// IPv6 address counted by its /64) may write maxRowsPerSource failure
// entries a minute; anonymous sources together may write
// maxAnonymousRowsPerMinute, keeping the rest of the maxRowsPerMinute
// ceiling for authenticated actors. What is held back is counted in one
// audit.failures_suppressed entry a minute, which names the sources that
// were held back most.
const (
	windowDur                 = time.Minute
	maxWindows                = 4096
	maxRowsPerMinute          = 120
	maxAnonymousRowsPerMinute = 80
	maxRowsPerSource          = 20
	// maxTracked bounds how many distinct suppressed sources a minute
	// remembers; the rest are only counted.
	maxTracked = 256
	// topSuppressed is how many of them the suppressed entry lists.
	topSuppressed = 10
)

// window is an open merge window: the first failure, already written, and
// the repeats seen since.
type window struct {
	opened      time.Time
	ev          Event
	repeats     int
	firstRepeat time.Time
	lastAt      time.Time
}

// suppressedKey is a source of held-back failures, as the suppressed
// entry lists it.
type suppressedKey struct {
	actor, ip, action string
}

type aggregator struct {
	windows map[string]*window
	minute  time.Time
	// written counts this minute's entries: in all, by anonymous
	// sources, and by source.
	written     int
	anonWritten int
	bySource    map[string]int
	// suppressed counts this minute's held-back failures by status class
	// ("4xx", "5xx", "other"), and by source for the first maxTracked
	// sources.
	suppressed map[string]int64
	sources    map[suppressedKey]int64
}

func newAggregator() *aggregator {
	a := &aggregator{windows: map[string]*window{}}
	a.resetMinute()
	return a
}

func (a *aggregator) resetMinute() {
	a.written, a.anonWritten = 0, 0
	a.bySource = map[string]int{}
	a.suppressed = map[string]int64{}
	a.sources = map[suppressedKey]int64{}
}

func statusClass(status int) string {
	switch {
	case status >= 500:
		return "5xx"
	case status >= 400:
		return "4xx"
	default:
		return "other"
	}
}

// source is whose budget a failure counts against, and whether that
// source is anonymous: an actor with an ID, or else the client address,
// an IPv6 address by its /64 so one host can't spread its failures over
// its addresses.
func source(ev Event) (string, bool) {
	if ev.Actor.ID != "" {
		return "actor:" + ev.Actor.Kind + ":" + ev.Actor.ID, false
	}
	if ev.Actor.Kind == KindSystem {
		return "system", false
	}
	return "ip:" + ipPrefix(ev.ClientIP), true
}

// ipPrefix is ip, or its /64 for IPv6.
func ipPrefix(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4() || addr.Is4In6() {
		return ip
	}
	p, _ := addr.Prefix(64) // a valid IPv6 address always has a /64
	return p.String()
}

// add takes one failure and returns the entries to write now: the first
// of its kind is written at once, and repeats within the window are
// counted.
func (a *aggregator) add(ev Event, key string, now time.Time) []Event {
	out := a.rollMinute(now)
	if w, ok := a.windows[key]; ok {
		if now.Sub(w.opened) < windowDur {
			w.repeats++
			if w.repeats == 1 {
				w.firstRepeat = ev.At
			}
			w.lastAt = ev.At
			return out
		}
		out = append(out, a.close(w)...)
		delete(a.windows, key)
	}
	if len(a.windows) >= maxWindows {
		a.suppress(ev, 1)
		return out
	}
	a.windows[key] = &window{opened: now, ev: ev}
	return append(out, a.emit(ev)...)
}

// tick closes expired windows, or every window with closeAll, and returns
// the entries to write.
func (a *aggregator) tick(now time.Time, closeAll bool) []Event {
	out := a.rollMinute(now)
	for k, w := range a.windows {
		if closeAll || now.Sub(w.opened) >= windowDur {
			out = append(out, a.close(w)...)
			delete(a.windows, k)
		}
	}
	if closeAll {
		out = append(out, a.suppressedEvent(now)...)
	}
	return out
}

// close returns the summary entry of a window with repeats: its
// repeat_count is the number of repeats after the first entry.
func (a *aggregator) close(w *window) []Event {
	if w.repeats == 0 {
		return nil
	}
	ev := w.ev
	ev.At = w.firstRepeat
	ev.RepeatCount = w.repeats
	ev.LastAt = w.lastAt.UTC()
	return a.emit(ev)
}

// emit returns ev unless its source's budget, the anonymous budget or
// this minute's ceiling is spent, when it counts ev as suppressed.
func (a *aggregator) emit(ev Event) []Event {
	src, anon := source(ev)
	if a.written >= maxRowsPerMinute || (anon && a.anonWritten >= maxAnonymousRowsPerMinute) ||
		a.bySource[src] >= maxRowsPerSource {
		a.suppress(ev, int64(max(ev.RepeatCount, 1)))
		return nil
	}
	a.written++
	if anon {
		a.anonWritten++
	}
	a.bySource[src]++
	return []Event{ev}
}

// suppress counts n held-back failures like ev.
func (a *aggregator) suppress(ev Event, n int64) {
	a.suppressed[statusClass(ev.Status)] += n
	k := suppressedKey{actor: ev.Actor.Name, ip: ev.ClientIP, action: ev.Action}
	if ev.Actor.ID != "" || ev.Actor.Kind == KindSystem {
		k.ip = ""
	}
	if _, ok := a.sources[k]; ok || len(a.sources) < maxTracked {
		a.sources[k] += n
	}
}

// rollMinute starts a new minute's budgets when the minute changed,
// returning the last minute's suppressed count entry.
func (a *aggregator) rollMinute(now time.Time) []Event {
	m := now.Truncate(time.Minute)
	if m.Equal(a.minute) {
		return nil
	}
	out := a.suppressedEvent(now)
	a.minute = m
	a.resetMinute()
	return out
}

// suppressedEvent returns the audit.failures_suppressed entry for what
// was held back, and resets the counts, or nothing when none was. Its
// details hold the count by status class, the total, and the sources
// held back most, with their actor, address, action and count.
func (a *aggregator) suppressedEvent(now time.Time) []Event {
	var total int64
	details := map[string]any{}
	for class, n := range a.suppressed {
		total += n
		details[class] = n
	}
	if total == 0 {
		return nil
	}
	details["total"] = total
	keys := make([]suppressedKey, 0, len(a.sources))
	for k := range a.sources {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ki, kj := keys[i], keys[j]
		if a.sources[ki] != a.sources[kj] {
			return a.sources[ki] > a.sources[kj]
		}
		if ki.actor != kj.actor {
			return ki.actor < kj.actor
		}
		if ki.ip != kj.ip {
			return ki.ip < kj.ip
		}
		return ki.action < kj.action
	})
	top := make([]map[string]any, 0, min(len(keys), topSuppressed))
	for _, k := range keys[:min(len(keys), topSuppressed)] {
		s := map[string]any{"actor": k.actor, "action": k.action, "count": a.sources[k]}
		if k.ip != "" {
			s["ip"] = k.ip
		}
		top = append(top, s)
	}
	details["sources"] = top
	a.suppressed = map[string]int64{}
	a.sources = map[suppressedKey]int64{}
	return []Event{newEvent(now, System, Request{}, suppressedAction, OutcomeFailure, Target{}, details, 0, "")}
}

// suppressedAction is the action of the suppressed count entry.
const suppressedAction = "audit.failures_suppressed"
