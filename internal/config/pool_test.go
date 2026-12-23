package config

import (
	"strings"
	"testing"
	"time"
)

func window(t *testing.T, s string) PoolWindow {
	t.Helper()
	var w PoolWindow
	if err := w.UnmarshalText([]byte(s)); err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return w
}

func TestPoolWindowText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"weekdays 08:00-18:00 3":   "weekdays 08:00-18:00 3",
		"Mon-Fri 9:00-17:00 1":     "",
		"mon-fri 09:00-17:00 1":    "mon-fri 09:00-17:00 1",
		"fri-mon 22:00-06:00 2":    "fri-mon 22:00-06:00 2",
		"daily 00:00-24:00 0":      "daily 00:00-24:00 0",
		"weekends 10:00-12:00 1":   "weekends 10:00-12:00 1",
		"sun 10:00-12:00 100":      "sun 10:00-12:00 100",
		"sun 10:00-10:00 1":        "",
		"sun 10:00 1":              "",
		"sun 10:00-12:00":          "",
		"someday 10:00-12:00 1":    "",
		"mon-funday 10:00-12:00 1": "",
		"sun 10:00-12:00 101":      "",
		"sun 10:00-12:00 -1":       "",
		"sun 24:00-12:00 1":        "",
		"sun 10:60-12:00 1":        "",
		"sun 10:00-25:00 1":        "",
		"sun aa:00-12:00 1":        "",
	} {
		var w PoolWindow
		err := w.UnmarshalText([]byte(in))
		if want == "" {
			if err == nil {
				t.Errorf("%q parsed as %+v", in, w)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if b, _ := w.MarshalText(); string(b) != want {
			t.Errorf("%q written as %q", in, b)
		}
	}
}

func TestPoolTarget(t *testing.T) {
	t.Parallel()
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	p := Pool{Mode: "schedule", Schedule: []PoolWindow{
		window(t, "weekdays 08:00-18:00 3"), window(t, "daily 07:00-09:00 1"), window(t, "fri 22:00-02:00 2"),
		// Made without UnmarshalText, as from a database spec's JSON.
		{Days: "sun", From: 12 * 60, To: 13 * 60, Size: 4},
	}}
	for _, tt := range []struct {
		at   string
		want int
	}{
		{"2026-12-17T07:30:00", 1}, // Thursday, only the daily window
		{"2026-12-17T08:00:00", 3}, // both: the largest wins
		{"2026-12-17T18:00:00", 0}, // the end is out
		{"2026-12-18T23:00:00", 2}, // Friday night
		{"2026-12-19T01:59:00", 2}, // past midnight into Saturday
		{"2026-12-19T02:00:00", 0}, // ended
		{"2026-12-19T08:30:00", 1}, // Saturday: no weekday window
		{"2026-12-20T12:30:00", 4}, // Sunday's window from JSON
		{"2026-12-20T01:00:00", 0}, // Friday's window doesn't reach Sunday
	} {
		local, err := time.ParseInLocation("2006-01-02T15:04:05", tt.at, ny)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Target(local.UTC(), ny); got != tt.want {
			t.Errorf("target at %s = %d, want %d", tt.at, got, tt.want)
		}
	}
	if p.Peak() != 4 {
		t.Errorf("peak = %d", p.Peak())
	}
	// Across the change to daylight time the window follows the wall
	// clock: 08:00 in New York is 13:00 UTC in March before the change
	// and 12:00 UTC after it.
	before := time.Date(2026, 3, 6, 13, 0, 0, 0, time.UTC)
	after := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)
	if p.Target(before, ny) != 3 || p.Target(after, ny) != 3 || p.Target(after.Add(-time.Minute), ny) != 1 {
		t.Errorf("targets across DST = %d, %d, %d", p.Target(before, ny), p.Target(after, ny), p.Target(after.Add(-time.Minute), ny))
	}
	// On the change's night the skipped hour is never covered, and the
	// pool's windows still apply after it.
	night := Pool{Mode: "schedule", Schedule: []PoolWindow{window(t, "sun 02:00-03:00 1"), window(t, "sun 03:00-04:00 2")}}
	if got := night.Target(time.Date(2026, 3, 8, 7, 30, 0, 0, time.UTC), ny); got != 2 {
		t.Errorf("target after the skipped hour = %d", got)
	}
	fixed := Pool{Mode: "fixed", Size: 2}
	if fixed.Target(before, time.UTC) != 2 || fixed.Peak() != 2 {
		t.Error("fixed pool target")
	}
	off := Pool{Mode: "off", Size: 2}
	if off.Target(before, time.UTC) != 0 || off.Peak() != 0 {
		t.Error("off pool target")
	}
}

func TestPoolLocation(t *testing.T) {
	t.Parallel()
	if got := (Pool{TimeZone: "Europe/Paris"}).Location("America/New_York").String(); got != "Europe/Paris" {
		t.Errorf("own zone = %s", got)
	}
	if got := (Pool{}).Location("America/New_York").String(); got != "America/New_York" {
		t.Errorf("installation zone = %s", got)
	}
	if got := (Pool{TimeZone: "Nowhere/Else"}).Location("").String(); got != "UTC" {
		t.Errorf("fallback = %s", got)
	}
}

func TestBudget(t *testing.T) {
	t.Parallel()
	var b Budget
	for in, want := range map[string]Budget{"off": Unlimited, "0": 0, " 2500 ": 2500} {
		if err := b.UnmarshalText([]byte(in)); err != nil || b != want {
			t.Errorf("%q = %d, %v", in, b, err)
		}
	}
	for _, in := range []string{"-1", "1.5", "unlimited", ""} {
		if err := b.UnmarshalText([]byte(in)); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
	if s, _ := Budget(Unlimited).MarshalText(); string(s) != "off" {
		t.Errorf("unlimited = %s", s)
	}
	if s, _ := Budget(12).MarshalText(); string(s) != "12" || Budget(12).IsUnlimited() {
		t.Errorf("12 = %s", s)
	}
}

func TestPoolFromEnv(t *testing.T) {
	t.Parallel()
	c, err := LoadWith(emptyConfig(t), envMap(map[string]string{
		"TIDEPOOL_DEFAULTS_POOL_MODE":       "schedule",
		"TIDEPOOL_DEFAULTS_POOL_SCHEDULE":   "weekdays 08:00-18:00 3, weekends 10:00-14:00 1",
		"TIDEPOOL_DEFAULTS_POOL_TIME_ZONE":  "Europe/Paris",
		"TIDEPOOL_QUOTAS_POOL_BUDGET_CENTS": "5000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Defaults.Pool
	if p.Mode != "schedule" || len(p.Schedule) != 2 || p.Schedule[1].Size != 1 || p.TimeZone != "Europe/Paris" ||
		c.Quotas.PoolBudgetCents != 5000 {
		t.Errorf("pool = %+v, budget %d", p, c.Quotas.PoolBudgetCents)
	}
}

func TestPoolValidation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_MODE": "always"}, "pool.mode"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_MODE": "fixed"}, "must be at least 1"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_SIZE": "101"}, "must be from 0 to 100"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_MODE": "schedule"}, "at least one window"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_TIME_ZONE": "Local"}, "IANA"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_TIME_ZONE": "Mars/Base"}, "IANA"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_REGION": "bad region"}, "pool.region"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_MAX_AGE": "0s"}, "pool.max_age"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_SCHEDULE": strings.Repeat("daily 01:00-02:00 1,", 51)}, "at most 50 windows"},
		{map[string]string{"TIDEPOOL_DEFAULTS_POOL_SCHEDULE": "daily 01:00-01:00 1"}, "another time"},
		{map[string]string{"TIDEPOOL_QUOTAS_POOL_BUDGET_CENTS": "lots"}, "invalid budget"},
	} {
		_, err := LoadWith(emptyConfig(t), envMap(tt.env))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%v: error %v, want %q", tt.env, err, tt.want)
		}
	}
}

func TestPoolRegion(t *testing.T) {
	t.Parallel()
	s := TemplateSettings{Regions: []string{"a", "b"}}
	if s.PoolRegion() != "a" {
		t.Errorf("default pool region = %q", s.PoolRegion())
	}
	s.Pool.Region = "b"
	if s.PoolRegion() != "b" {
		t.Errorf("pool region = %q", s.PoolRegion())
	}
	if (TemplateSettings{}).PoolRegion() != "" {
		t.Error("pool region without regions")
	}
}

func TestTemplatePoolRegionMustBeTheTemplates(t *testing.T) {
	t.Parallel()
	s := TemplateSettings{TemplateDefaults: Default().Defaults}
	s.Regions = []string{"a"}
	s.Pool.Region = "b"
	ch := &checker{}
	s.validate(ch, "")
	if !strings.Contains(strings.Join(ch.problems, "\n"), "pool.region: must be one of the template's regions") {
		t.Errorf("problems = %q", ch.problems)
	}
	s.Pool.Region = "a"
	ch = &checker{}
	s.validate(ch, "")
	if strings.Contains(strings.Join(ch.problems, "\n"), "pool.region") {
		t.Errorf("problems = %q", ch.problems)
	}
}
