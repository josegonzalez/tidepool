package commands

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/logtest"
)

// TestWarnHTTPIssuer warns when public_url becomes http, at startup or
// on a reload that changes it, whatever the scheme's case.
func TestWarnHTTPIssuer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		old, next string
		warn      bool
	}{
		{"", "http://tidepool.test", true},
		{"", "HTTP://tidepool.test", true},
		{"https://tidepool.test", "http://tidepool.test", true},
		{"http://tidepool.test", "http://tidepool.test", false},
		{"", "https://tidepool.test", false},
		{"http://tidepool.test", "", false},
	} {
		logs := &logtest.Buffer{}
		warnHTTPIssuer(slog.New(slog.NewTextHandler(logs, nil)), tc.old, tc.next)
		if got := strings.Contains(logs.String(), "https issuer"); got != tc.warn {
			t.Errorf("%q -> %q: warned %v, want %v", tc.old, tc.next, got, tc.warn)
		}
	}
}
