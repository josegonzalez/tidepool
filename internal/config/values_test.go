package config

import (
	"encoding"
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want time.Duration
		err  string
	}{
		{in: "1h", want: time.Hour},
		{in: " 15m ", want: 15 * time.Minute},
		{in: "1h30m", want: 90 * time.Minute},
		{in: "30d", want: 30 * Day},
		{in: "1.5d", want: 36 * time.Hour},
		{in: "1y", want: Year},
		{in: "off", want: 0},
		{in: "0", want: 0},
		{in: "", err: "empty duration"},
		{in: "abc", err: `invalid duration "abc"`},
		{in: "xd", err: `invalid duration "xd"`},
		{in: "NaNd", err: `invalid duration "NaNd"`},
		{in: "1e300y", err: `invalid duration "1e300y"`},
		{in: "106752d", err: `invalid duration "106752d"`},
		{in: "9223372036ns", want: 9223372036},
		{in: "-1h", err: "must not be negative"},
		{in: "-2d", err: "must not be negative"},
	}
	for _, tt := range tests {
		got, err := ParseDuration(tt.in)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("ParseDuration(%q) error = %v, want %q", tt.in, err, tt.err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	t.Parallel()
	tests := map[time.Duration]string{
		0:                       "off",
		Year:                    "1y",
		2 * Year:                "2y",
		30 * Day:                "30d",
		24 * time.Hour:          "1d",
		8 * time.Hour:           "8h",
		90 * time.Minute:        "90m",
		15 * time.Second:        "15s",
		1500 * time.Millisecond: "1.5s",
	}
	for in, want := range tests {
		if got := FormatDuration(in); got != want {
			t.Errorf("FormatDuration(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want int64
		err  string
	}{
		{in: "20G", want: 20 << 30},
		{in: "20GB", want: 20 << 30},
		{in: "20GiB", want: 20 << 30},
		{in: "5gb", want: 5 << 30},
		{in: "1.5K", want: 1536},
		{in: "512", want: 512},
		{in: "512B", want: 512},
		{in: "2T", want: 2 << 40},
		{in: "1P", want: 1 << 50},
		{in: "3M", want: 3 << 20},
		{in: "0", want: 0},
		{in: "", err: `invalid size ""`},
		{in: "big", err: `invalid size "big"`},
		{in: "1e30P", err: `invalid size "1e30P"`},
		{in: "9223372036854775807", err: `invalid size "9223372036854775807"`},
		{in: "8E", err: `invalid size "8E"`},
		{in: "-1G", err: "must not be negative"},
	}
	for _, tt := range tests {
		got, err := ParseSize(tt.in)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("ParseSize(%q) error = %v, want %q", tt.in, err, tt.err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("ParseSize(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
}

func TestFormatSize(t *testing.T) {
	t.Parallel()
	tests := map[int64]string{0: "0", 512: "512", 1536: "1536", 1 << 10: "1K", 5 << 30: "5G", 200 << 30: "200G", 3 << 40: "3T", 1 << 50: "1P"}
	for in, want := range tests {
		if got := FormatSize(in); got != want {
			t.Errorf("FormatSize(%d) = %q, want %q", in, got, want)
		}
	}
}

// textValue is a value type under test.
type textValue interface {
	encoding.TextUnmarshaler
	encoding.TextMarshaler
}

func TestValueTypesRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		new  func() textValue
		in   string
		out  string
		err  string
	}{
		{name: "duration", new: func() textValue { return new(Duration) }, in: "7d", out: "7d"},
		{name: "duration bad", new: func() textValue { return new(Duration) }, in: "soon", err: "invalid duration"},
		{name: "size", new: func() textValue { return new(Size) }, in: "5GB", out: "5G"},
		{name: "size bad", new: func() textValue { return new(Size) }, in: "lots", err: "invalid size"},
		{name: "count", new: func() textValue { return new(Count) }, in: "3", out: "3"},
		{name: "count unlimited", new: func() textValue { return new(Count) }, in: "unlimited", out: "unlimited"},
		{name: "count negative", new: func() textValue { return new(Count) }, in: "-3", err: "must be unlimited or a whole number"},
		{name: "count fraction", new: func() textValue { return new(Count) }, in: "1.5", err: "must be unlimited or a whole number"},
		{name: "size limit", new: func() textValue { return new(SizeLimit) }, in: "200G", out: "200G"},
		{name: "size limit unlimited", new: func() textValue { return new(SizeLimit) }, in: "unlimited", out: "unlimited"},
		{name: "size limit bad", new: func() textValue { return new(SizeLimit) }, in: "-1", err: "must be unlimited or a size"},
		{name: "amount", new: func() textValue { return new(Amount) }, in: "12.5", out: "12.5"},
		{name: "amount unlimited", new: func() textValue { return new(Amount) }, in: "unlimited", out: "unlimited"},
		{name: "amount negative", new: func() textValue { return new(Amount) }, in: "-1", err: "must be unlimited or a number"},
		{name: "amount inf", new: func() textValue { return new(Amount) }, in: "Inf", err: "must be unlimited or a number"},
		{name: "amount nan", new: func() textValue { return new(Amount) }, in: "NaN", err: "must be unlimited or a number"},
		{name: "percent", new: func() textValue { return new(Percent) }, in: "80%", out: "80%"},
		{name: "percent bare", new: func() textValue { return new(Percent) }, in: "12.5", out: "12.5%"},
		{name: "percent high", new: func() textValue { return new(Percent) }, in: "101%", err: "from 0% to 100%"},
		{name: "percent bad", new: func() textValue { return new(Percent) }, in: "most", err: "from 0% to 100%"},
		{name: "percent nan", new: func() textValue { return new(Percent) }, in: "NaN", err: "from 0% to 100%"},
		{name: "port range", new: func() textValue { return new(PortRange) }, in: "60000-61000", out: "60000-61000"},
		{name: "port range spaces", new: func() textValue { return new(PortRange) }, in: " 1 - 2 ", out: "1-2"},
		{name: "single port", new: func() textValue { return new(PortRange) }, in: "60001", out: "60001-60001"},
		{name: "port range reversed", new: func() textValue { return new(PortRange) }, in: "61000-60000", err: "invalid port range"},
		{name: "port range zero", new: func() textValue { return new(PortRange) }, in: "0-10", err: "invalid port range"},
		{name: "port range high", new: func() textValue { return new(PortRange) }, in: "1-70000", err: "invalid port range"},
		{name: "port range bad", new: func() textValue { return new(PortRange) }, in: "a-b", err: "invalid port range"},
	}
	for _, tt := range tests {
		v := tt.new()
		err := v.UnmarshalText([]byte(tt.in))
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: UnmarshalText(%q) error = %v, want %q", tt.name, tt.in, err, tt.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: UnmarshalText(%q): %v", tt.name, tt.in, err)
			continue
		}
		out, _ := v.MarshalText()
		if string(out) != tt.out {
			t.Errorf("%s: MarshalText = %q, want %q", tt.name, out, tt.out)
		}
	}
}

func TestValueHelpers(t *testing.T) {
	t.Parallel()
	if Duration(time.Minute).Std() != time.Minute {
		t.Error("Duration.Std")
	}
	if !Count(Unlimited).IsUnlimited() || Count(3).IsUnlimited() {
		t.Error("Count.IsUnlimited")
	}
	if !SizeLimit(Unlimited).IsUnlimited() || SizeLimit(3).IsUnlimited() {
		t.Error("SizeLimit.IsUnlimited")
	}
	if !Amount(Unlimited).IsUnlimited() || Amount(3).IsUnlimited() {
		t.Error("Amount.IsUnlimited")
	}
	if n := (PortRange{Low: 60000, High: 61000}).Len(); n != 1001 {
		t.Errorf("PortRange.Len = %d, want 1001", n)
	}
}
