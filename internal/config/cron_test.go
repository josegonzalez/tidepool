package config

import (
	"testing"
	"time"
)

func TestScheduleNext(t *testing.T) {
	t.Parallel()
	// A Thursday.
	at := time.Date(2026, 12, 17, 12, 34, 56, 0, time.UTC)
	for _, c := range []struct {
		spec string
		want time.Time
	}{
		{"@hourly", time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)},
		{"@daily", time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)},
		{"@weekly", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)},
		{"@monthly", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"@yearly", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"*/15 * * * *", time.Date(2026, 12, 17, 12, 45, 0, 0, time.UTC)},
		{"35 12 * * *", time.Date(2026, 12, 17, 12, 35, 0, 0, time.UTC)},
		{"34 12 * * *", time.Date(2026, 12, 18, 12, 34, 0, 0, time.UTC)},
		{"0 3 * * mon-fri", time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)},
		{"0 3 * * 7", time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)},
		// Both day fields restricted: either matches.
		{"0 0 25 * mon", time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)},
		{"0 0 29 2 *", time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)},
		{"5/20 1 * * *", time.Date(2026, 12, 18, 1, 5, 0, 0, time.UTC)},
		{"0 0 1 jan-mar/2 *", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		sc, err := CompileSchedule(c.spec)
		if err != nil {
			t.Fatalf("%q: %v", c.spec, err)
		}
		got, ok := sc.Next(at)
		if !ok || !got.Equal(c.want) {
			t.Errorf("%q: Next = %v, %v; want %v", c.spec, got, ok, c.want)
		}
		if !sc.On() {
			t.Errorf("%q isn't on", c.spec)
		}
	}
	off, err := CompileSchedule("off")
	if err != nil || off.On() {
		t.Fatalf("off = %+v, %v", off, err)
	}
	if _, ok := off.Next(at); ok {
		t.Error("off runs")
	}
	// 31 April never comes.
	never, err := CompileSchedule("0 0 31 4 *")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := never.Next(at); ok {
		t.Errorf("31 April = %v", got)
	}
}
