package agent

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
)

// TestPenaltyExemption: the loopback is exempt from the penalties of an
// sshd that knows them, whatever the case it writes its options in, and
// the settings of one that doesn't are without the option, also when it
// can't say.
func TestPenaltyExemption(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		knows  string
		broken bool
		want   bool
	}{
		"9.8":          {knows: "persourcepenaltyexemptlist none\n", want: true},
		"10.6":         {knows: "PerSourcePenaltyExemptList none\n", want: true},
		"older":        {},
		"another name": {knows: "persourcepenaltyexemptlistx none\n"},
		"it can't say": {knows: "persourcepenaltyexemptlist none\n", broken: true},
	} {
		for _, own := range []bool{false, true} {
			s, m, _ := newContainer(t)
			m.Knows = tc.knows
			where := SSHDDropIn
			if own {
				where = SSHDConfig
				m.Write(SSHDConfig, "Port 22\n")
			}
			if tc.broken {
				m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
					if slices.Contains(args, "/dev/null") {
						return errors.New("exit status 255")
					}
					return agenttest.ErrDefault
				})
			}
			// Again, with the option in the settings.
			for range 2 {
				if _, err := s.sshd(t.Context(), []string{testCAKey}); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if got := m.Read(where); strings.Contains(got, penaltyExemption) != tc.want || !strings.Contains(got, SSHDDirectives) {
					t.Errorf("%s: %s = %q", name, where, got)
				}
			}
		}
	}
}
