package config

import (
	"encoding"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// The value types below read the units the configuration reference uses
// (PRD §7.25.1): durations with d and y suffixes, binary sizes such as
// 20G, quota limits that may be "unlimited", and percentages. Each reads
// the same text from YAML and from an environment variable, and writes
// it back in the same form for the redacted view.

// Day and Year are the lengths the d and y duration suffixes stand for.
const (
	Day  = 24 * time.Hour
	Year = 365 * Day
)

// Unlimited is the value a Count, SizeLimit or Amount holds when it is
// set to "unlimited".
const Unlimited = -1

// unlimitedText is how an unlimited quota is written.
const unlimitedText = "unlimited"

// Duration is a length of time. On top of Go's duration syntax ("90s",
// "1h30m") it reads a whole or decimal number of days or years ("30d",
// "1y", a year being 365 days), and "off", which is 0.
type Duration time.Duration

// Std returns d as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// UnmarshalText reads a duration.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalText writes d in the largest unit that holds it exactly, so a
// default reads as it is written in the reference ("30d", "1y", "15m").
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(FormatDuration(time.Duration(d))), nil
}

// ParseDuration reads a Duration's text. Negative durations are refused.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if s == "off" {
		return 0, nil
	}
	var d time.Duration
	if unit, ok := map[byte]time.Duration{'d': Day, 'y': Year}[s[len(s)-1]]; ok {
		n, err := strconv.ParseFloat(s[:len(s)-1], 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n*float64(unit) >= float64(math.MaxInt64) {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = time.Duration(n * float64(unit))
	} else {
		v, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = v
	}
	if d < 0 {
		return 0, fmt.Errorf("invalid duration %q: must not be negative", s)
	}
	return d, nil
}

// FormatDuration writes d as Duration's MarshalText does: "off" for 0,
// else a whole number of the largest unit among y, d, h, m and s that
// divides it, else Go's own form.
func FormatDuration(d time.Duration) string {
	if d == 0 {
		return "off"
	}
	for _, u := range []struct {
		unit   time.Duration
		suffix string
	}{{Year, "y"}, {Day, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if d%u.unit == 0 {
			return strconv.FormatInt(int64(d/u.unit), 10) + u.suffix
		}
	}
	return d.String()
}

// Size is a number of bytes. It reads a number with an optional unit:
// K, M, G, T or P, each optionally followed by B or iB, in any case.
// Units are binary, so "20G", "20GB" and "20GiB" are all 20 × 1024³.
type Size int64

// UnmarshalText reads a size.
func (s *Size) UnmarshalText(text []byte) error {
	v, err := ParseSize(string(text))
	if err != nil {
		return err
	}
	*s = Size(v)
	return nil
}

// MarshalText writes s in the largest binary unit that holds it exactly
// ("20G", "5G", "512").
func (s Size) MarshalText() ([]byte, error) { return []byte(FormatSize(int64(s))), nil }

var sizeUnits = []struct {
	suffix string
	factor int64
}{{"P", 1 << 50}, {"T", 1 << 40}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}}

// ParseSize reads a Size's text. Negative sizes are refused.
func ParseSize(s string) (int64, error) {
	raw := s
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimSuffix(s, "B"), "I")
	factor := int64(1)
	for _, u := range sizeUnits {
		if strings.HasSuffix(s, u.suffix) {
			factor = u.factor
			s = strings.TrimSuffix(s, u.suffix)
			break
		}
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n*float64(factor) >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("invalid size %q", raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("invalid size %q: must not be negative", raw)
	}
	return int64(n * float64(factor)), nil
}

// FormatSize writes n bytes in the largest binary unit that divides it.
func FormatSize(n int64) string {
	if n != 0 {
		for _, u := range sizeUnits {
			if n%u.factor == 0 {
				return strconv.FormatInt(n/u.factor, 10) + u.suffix
			}
		}
	}
	return strconv.FormatInt(n, 10)
}

// Count is a whole-number quota limit, or Unlimited.
type Count int64

// UnmarshalText reads "unlimited" or a whole number of at least 0.
func (c *Count) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == unlimitedText {
		*c = Unlimited
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return fmt.Errorf("invalid limit %q: must be %s or a whole number", s, unlimitedText)
	}
	*c = Count(n)
	return nil
}

// MarshalText writes c.
func (c Count) MarshalText() ([]byte, error) {
	if c == Unlimited {
		return []byte(unlimitedText), nil
	}
	return []byte(strconv.FormatInt(int64(c), 10)), nil
}

// IsUnlimited reports whether c is Unlimited.
func (c Count) IsUnlimited() bool { return c == Unlimited }

// SizeLimit is a size quota limit, or Unlimited.
type SizeLimit int64

// UnmarshalText reads "unlimited" or a Size.
func (l *SizeLimit) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == unlimitedText {
		*l = Unlimited
		return nil
	}
	n, err := ParseSize(s)
	if err != nil {
		return fmt.Errorf("invalid limit %q: must be %s or a size", s, unlimitedText)
	}
	*l = SizeLimit(n)
	return nil
}

// MarshalText writes l.
func (l SizeLimit) MarshalText() ([]byte, error) {
	if l == Unlimited {
		return []byte(unlimitedText), nil
	}
	return []byte(FormatSize(int64(l))), nil
}

// IsUnlimited reports whether l is Unlimited.
func (l SizeLimit) IsUnlimited() bool { return l == Unlimited }

// Amount is a quota limit counted in a number that may have a fraction,
// such as hours or an estimated cost per month, or Unlimited.
type Amount float64

// UnmarshalText reads "unlimited" or a number of at least 0.
func (a *Amount) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	if s == unlimitedText {
		*a = Unlimited
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 || math.IsInf(n, 0) || math.IsNaN(n) {
		return fmt.Errorf("invalid limit %q: must be %s or a number", s, unlimitedText)
	}
	*a = Amount(n)
	return nil
}

// MarshalText writes a.
func (a Amount) MarshalText() ([]byte, error) {
	if a == Unlimited {
		return []byte(unlimitedText), nil
	}
	return []byte(strconv.FormatFloat(float64(a), 'f', -1, 64)), nil
}

// IsUnlimited reports whether a is Unlimited.
func (a Amount) IsUnlimited() bool { return a == Unlimited }

// Percent is a percentage from 0 to 100, written with or without a
// trailing "%".
type Percent float64

// UnmarshalText reads a percentage.
func (p *Percent) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	n, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
	if err != nil || math.IsNaN(n) || n < 0 || n > 100 {
		return fmt.Errorf("invalid percentage %q: must be from 0%% to 100%%", s)
	}
	*p = Percent(n)
	return nil
}

// MarshalText writes p with a trailing "%".
func (p Percent) MarshalText() ([]byte, error) {
	return []byte(strconv.FormatFloat(float64(p), 'f', -1, 64) + "%"), nil
}

// PortRange is an inclusive range of ports, written "low-high" or as a
// single port.
type PortRange struct {
	Low  int
	High int
}

// UnmarshalText reads a port range.
func (r *PortRange) UnmarshalText(text []byte) error {
	s := strings.TrimSpace(string(text))
	lo, hi, found := strings.Cut(s, "-")
	if !found {
		hi = lo
	}
	l, errL := strconv.Atoi(strings.TrimSpace(lo))
	h, errH := strconv.Atoi(strings.TrimSpace(hi))
	if errL != nil || errH != nil || l < 1 || h > 65535 || l > h {
		return fmt.Errorf("invalid port range %q: must be low-high with ports from 1 to 65535", s)
	}
	*r = PortRange{Low: l, High: h}
	return nil
}

// UnmarshalYAML reads a port range from a single value only, so a
// mapping can't set Low and High around the range check.
func (r *PortRange) UnmarshalYAML(n *yaml.Node) error { return decodeScalar(n, r) }

// decodeScalar reads a YAML node into u, refusing a list or a mapping.
func decodeScalar(n *yaml.Node, u encoding.TextUnmarshaler) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: must be a single value, not a list or mapping", n.Line)
	}
	return u.UnmarshalText([]byte(n.Value))
}

// MarshalText writes r as "low-high".
func (r PortRange) MarshalText() ([]byte, error) {
	return []byte(fmt.Sprintf("%d-%d", r.Low, r.High)), nil
}

// Len is the number of ports in r.
func (r PortRange) Len() int { return r.High - r.Low + 1 }
