package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// cronMacros are the schedules written by name.
var cronMacros = []string{"@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}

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

// ParseSchedule checks a snapshot schedule (§7.29): "off", a macro such
// as @daily, or a five-field cron expression (minute, hour, day of month,
// month, day of week) with numbers, names, *, ranges, steps and lists.
func ParseSchedule(s string) error {
	if s == "off" || slices.Contains(cronMacros, s) {
		return nil
	}
	fields := strings.Fields(s)
	if len(fields) != len(cronFields) {
		return errors.New(`must be off, a macro such as @daily, or a cron expression of 5 fields`)
	}
	for i, f := range fields {
		spec := cronFields[i]
		for part := range strings.SplitSeq(f, ",") {
			if err := cronPart(part, spec.min, spec.max, spec.names); err != nil {
				return fmt.Errorf("%s field %q: %w", spec.name, f, err)
			}
		}
	}
	return nil
}

// cronPart checks one entry of a field's list: *, a value or a range,
// with an optional step.
func cronPart(part string, lo, hi int, names []string) error {
	rng, step, hasStep := strings.Cut(part, "/")
	if hasStep {
		n, err := strconv.Atoi(step)
		if err != nil || n < 1 || n > hi {
			return fmt.Errorf("step must be from 1 to %d", hi)
		}
	}
	if rng == "*" {
		return nil
	}
	from, to, isRange := strings.Cut(rng, "-")
	a, err := cronValue(from, lo, hi, names)
	if err != nil {
		return err
	}
	if !isRange {
		return nil
	}
	b, err := cronValue(to, lo, hi, names)
	if err != nil {
		return err
	}
	if a > b {
		return errors.New("a range must not run backwards")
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
