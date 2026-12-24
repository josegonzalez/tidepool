package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// cronMacros are the schedules written by name, and the expressions
// they stand for.
var cronMacros = map[string]string{
	"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
	"@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}

// cronFields are the five fields of a cron expression: their ranges and
// the names they take.
var cronFields = []struct {
	name     string
	min, max int
	names    []string
}{
	{"minute", 0, 59, nil},
	{"hour", 0, 23, nil},
	{"day of month", 1, 31, nil},
	{"month", 1, 12, []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}},
	// 0 and 7 are both Sunday.
	{"day of week", 0, 7, []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}},
}

// Schedule is a compiled snapshot schedule (§7.29): the minutes, hours,
// days of the month, months and days of the week it runs at, in UTC.
// The zero Schedule is off and never runs.
type Schedule struct {
	on bool
	// sets[i] holds the values field i allows, indexed by value.
	sets [5][]bool
	// domAny and dowAny are a day field that is *: when both day fields
	// are restricted, a day matching either runs, as in cron.
	domAny, dowAny bool
}

// ParseSchedule checks a snapshot schedule (§7.29): "off", a macro such
// as @daily, or a five-field cron expression (minute, hour, day of month,
// month, day of week) with numbers, names, *, ranges, steps and lists.
func ParseSchedule(s string) error {
	_, err := CompileSchedule(s)
	return err
}

// CompileSchedule compiles a schedule ParseSchedule accepts.
func CompileSchedule(s string) (Schedule, error) {
	if s == "off" {
		return Schedule{}, nil
	}
	if expr, ok := cronMacros[s]; ok {
		s = expr
	}
	fields := strings.Fields(s)
	if len(fields) != len(cronFields) {
		return Schedule{}, errors.New(`must be off, a macro such as @daily, or a cron expression of 5 fields`)
	}
	sc := Schedule{on: true}
	for i, f := range fields {
		spec := cronFields[i]
		set := make([]bool, spec.max+1)
		for part := range strings.SplitSeq(f, ",") {
			if err := cronPart(part, spec.min, spec.max, spec.names, set); err != nil {
				return Schedule{}, fmt.Errorf("%s field %q: %w", spec.name, f, err)
			}
		}
		sc.sets[i] = set
	}
	// Sunday is 0 and 7.
	dow := sc.sets[4]
	dow[0] = dow[0] || dow[7]
	sc.domAny, sc.dowAny = fields[2] == "*", fields[4] == "*"
	return sc, nil
}

// On reports whether the schedule ever runs.
func (sc Schedule) On() bool { return sc.on }

// dayMatches reports whether the schedule runs on t's day.
func (sc Schedule) dayMatches(t time.Time) bool {
	dom, dow := sc.sets[2][t.Day()], sc.sets[4][int(t.Weekday())]
	if !sc.domAny && !sc.dowAny {
		return dom || dow
	}
	return dom && dow
}

// maxScheduleSearch bounds Next's search: every schedule that can run
// runs within 8 years (29 February on a given weekday comes round in
// at most 28 years, but the day fields of such a schedule are ORed, so
// it runs on the weekday sooner).
const maxScheduleSearch = 8 * 366 * 24 * time.Hour

// Next returns the first minute after after (in UTC) that the schedule
// runs at, and false when it never does, as off, or 31 April.
func (sc Schedule) Next(after time.Time) (time.Time, bool) {
	if !sc.on {
		return time.Time{}, false
	}
	t := after.UTC().Truncate(time.Minute).Add(time.Minute)
	end := t.Add(maxScheduleSearch)
	for t.Before(end) {
		switch {
		case !sc.sets[3][int(t.Month())]:
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, time.UTC)
		case !sc.dayMatches(t):
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC)
		case !sc.sets[1][t.Hour()]:
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, time.UTC)
		case !sc.sets[0][t.Minute()]:
			t = t.Add(time.Minute)
		default:
			return t, true
		}
	}
	return time.Time{}, false
}

// cronPart reads one entry of a field's list into set: *, a value or a
// range, with an optional step.
func cronPart(part string, lo, hi int, names []string, set []bool) error {
	rng, step, hasStep := strings.Cut(part, "/")
	by := 1
	if hasStep {
		n, err := strconv.Atoi(step)
		if err != nil || n < 1 || n > hi {
			return fmt.Errorf("step must be from 1 to %d", hi)
		}
		by = n
	}
	from, to := lo, hi
	if rng != "*" {
		a, b, isRange := strings.Cut(rng, "-")
		var err error
		if from, err = cronValue(a, lo, hi, names); err != nil {
			return err
		}
		to = from
		if isRange {
			if to, err = cronValue(b, lo, hi, names); err != nil {
				return err
			}
		} else if hasStep {
			// A value with a step runs from the value to the end.
			to = hi
		}
		if from > to {
			return errors.New("a range must not run backwards")
		}
	}
	for v := from; v <= to; v += by {
		set[v] = true
	}
	return nil
}

func cronValue(s string, lo, hi int, names []string) (int, error) {
	if i := slices.Index(names, strings.ToLower(s)); i >= 0 {
		return i + lo, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("values must be from %d to %d", lo, hi)
	}
	return n, nil
}
