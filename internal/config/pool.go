package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Warm pools (PRD §7.5). A template's pool keeps a number of servers
// ready: a fixed size, or the sizes a schedule gives by weekday and time
// of day in a time zone. A schedule is a list of windows, each written
// "<days> <from>-<to> <size>", such as "weekdays 08:00-18:00 3": days
// are a day (mon), a range of days (mon-fri, or fri-mon across the
// weekend), daily, weekdays or weekends; from and to are times of day
// on the 24-hour clock, to may be 24:00, and a window whose to is before
// its from runs past midnight into the next day. Outside every window
// the pool keeps none, and where windows overlap the largest size wins.

// MaxPoolSize is the most servers a pool may keep ready.
const MaxPoolSize = 100

// MaxPoolWindows is the most windows a schedule may have.
const MaxPoolWindows = 50

// offText is how a budget without a limit is written.
const offText = "off"

// Budget is a whole number of cents a month, or Unlimited ("off").
type Budget int64

// UnmarshalText reads "off" or a whole number of at least 0.
func (b *Budget) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == offText {
		*b = Unlimited
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return fmt.Errorf("invalid budget %q: must be %s or a whole number of cents", s, offText)
	}
	*b = Budget(n)
	return nil
}

// MarshalText writes b.
func (b Budget) MarshalText() ([]byte, error) {
	if b == Unlimited {
		return []byte(offText), nil
	}
	return []byte(strconv.FormatInt(int64(b), 10)), nil
}

// IsUnlimited reports whether b is Unlimited.
func (b Budget) IsUnlimited() bool { return b == Unlimited }

// dayNames are the days a window names, by time.Weekday.
var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// PoolWindow is a window of a pool's schedule.
type PoolWindow struct {
	// Days is what the window's days were written as, lowercased.
	Days string
	// From and To are minutes after midnight; To may be 1440.
	From, To int
	// Size is how many servers the pool keeps ready in the window.
	Size int
	// days are the window's days by time.Weekday.
	days [7]bool
}

// UnmarshalText reads a window: "<days> <from>-<to> <size>".
func (w *PoolWindow) UnmarshalText(text []byte) error {
	fields := strings.Fields(strings.ToLower(string(text)))
	if len(fields) != 3 {
		return fmt.Errorf("invalid window %q: must be days, a time range and a size, such as \"weekdays 08:00-18:00 3\"", string(text))
	}
	days, err := parseDays(fields[0])
	if err != nil {
		return fmt.Errorf("invalid window %q: %w", string(text), err)
	}
	from, to, ok := strings.Cut(fields[1], "-")
	f, ferr := parseClock(from, false)
	t, terr := parseClock(to, true)
	if !ok || ferr != nil || terr != nil {
		return fmt.Errorf("invalid window %q: the times must be HH:MM-HH:MM, such as 08:00-18:00", string(text))
	}
	if f == t {
		return fmt.Errorf("invalid window %q: it must end at another time than it starts", string(text))
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 || size > MaxPoolSize {
		return fmt.Errorf("invalid window %q: the size must be a whole number from 0 to %d", string(text), MaxPoolSize)
	}
	*w = PoolWindow{Days: fields[0], From: f, To: t, Size: size, days: days}
	return nil
}

// MarshalText writes w as UnmarshalText reads it.
func (w PoolWindow) MarshalText() ([]byte, error) {
	return []byte(fmt.Sprintf("%s %s-%s %d", w.Days, clockText(w.From), clockText(w.To), w.Size)), nil
}

func clockText(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// parseClock reads HH:MM, and 24:00 when end is set.
func parseClock(s string, end bool) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	hh, herr := strconv.Atoi(h)
	mm, merr := strconv.Atoi(m)
	if !ok || len(h) != 2 || len(m) != 2 || herr != nil || merr != nil || hh < 0 || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	if hh == 24 && mm == 0 && end {
		return 24 * 60, nil
	}
	if hh > 23 {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	return hh*60 + mm, nil
}

// parseDays reads a window's days.
func parseDays(s string) ([7]bool, error) {
	var out [7]bool
	switch s {
	case "daily":
		for i := range out {
			out[i] = true
		}
		return out, nil
	case "weekdays":
		for i := 1; i <= 5; i++ {
			out[i] = true
		}
		return out, nil
	case "weekends":
		out[0], out[6] = true, true
		return out, nil
	}
	first, last, isRange := strings.Cut(s, "-")
	a := slices.Index(dayNames, first)
	b := a
	if isRange {
		b = slices.Index(dayNames, last)
	}
	if a < 0 || b < 0 {
		return out, fmt.Errorf("the days must be daily, weekdays, weekends, a day such as mon or a range such as mon-fri")
	}
	for d := a; ; d = (d + 1) % 7 {
		out[d] = true
		if d == b {
			break
		}
	}
	return out, nil
}

// on reports whether the window applies on the weekday d.
func (w PoolWindow) on(d time.Weekday) bool {
	days := w.days
	if days == ([7]bool{}) {
		// A window made without UnmarshalText reads its days now.
		days, _ = parseDays(w.Days)
	}
	return days[d]
}

// covers reports whether the window covers the wall-clock time t.
func (w PoolWindow) covers(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	d := t.Weekday()
	if w.From < w.To {
		return w.on(d) && m >= w.From && m < w.To
	}
	// Past midnight: from From on its day to To on the next.
	return (w.on(d) && m >= w.From) || (w.on((d+6)%7) && m < w.To)
}

// Location returns the time zone the pool's schedule is in: its own,
// else the installation's, else UTC.
func (p Pool) Location(installation string) *time.Location {
	for _, name := range []string{p.TimeZone, installation} {
		if name == "" {
			continue
		}
		if loc, err := time.LoadLocation(name); err == nil {
			return loc
		}
	}
	return time.UTC
}

// Target returns how many servers the pool keeps ready at now: 0 when
// it is off, its size when fixed, and for a schedule the largest size
// of the windows that cover now in loc, or 0 outside them.
func (p Pool) Target(now time.Time, loc *time.Location) int {
	switch p.Mode {
	case "fixed":
		return p.Size
	case "schedule":
		local := now.In(loc)
		n := 0
		for _, w := range p.Schedule {
			if w.covers(local) {
				n = max(n, w.Size)
			}
		}
		return n
	}
	return 0
}

// Peak is the most servers the pool ever keeps ready.
func (p Pool) Peak() int {
	switch p.Mode {
	case "fixed":
		return p.Size
	case "schedule":
		n := 0
		for _, w := range p.Schedule {
			n = max(n, w.Size)
		}
		return n
	}
	return 0
}

// validate checks the pool's settings, keys starting with p.
func (pl Pool) validate(ch *checker, p string) {
	ch.oneOf(p+"pool.mode", pl.Mode, "off", "fixed", "schedule")
	ch.positive(p+"pool.max_age", pl.MaxAge)
	if pl.Size < 0 || pl.Size > MaxPoolSize {
		ch.add(p+"pool.size", "must be from 0 to %d; got %d", MaxPoolSize, pl.Size)
	}
	if pl.Mode == "fixed" && pl.Size < 1 {
		ch.add(p+"pool.size", "must be at least 1 for pool.mode fixed")
	}
	if len(pl.Schedule) > MaxPoolWindows {
		ch.add(p+"pool.schedule", "must have at most %d windows", MaxPoolWindows)
	}
	if pl.Mode == "schedule" && len(pl.Schedule) == 0 {
		ch.add(p+"pool.schedule", "must have at least one window for pool.mode schedule")
	}
	if pl.TimeZone != "" {
		if _, err := time.LoadLocation(pl.TimeZone); err != nil || pl.TimeZone == "Local" {
			ch.add(p+"pool.time_zone", "must be an IANA time zone name such as UTC or Europe/Paris; got %q", pl.TimeZone)
		}
	}
	if pl.Region != "" && !regionRE.MatchString(pl.Region) {
		ch.add(p+"pool.region", "must be a region name of 1-64 letters, digits and . _ -")
	}
}

// PoolRegion is the region the template's pool runs in: pool.region,
// else the template's first region, else "".
func (s TemplateSettings) PoolRegion() string {
	if s.Pool.Region != "" {
		return s.Pool.Region
	}
	if len(s.Regions) > 0 {
		return s.Regions[0]
	}
	return ""
}
