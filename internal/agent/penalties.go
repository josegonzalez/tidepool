package agent

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
)

// From OpenSSH 9.8 on, sshd turns an address away for a while after a few
// logins from it that failed, or connections that never logged in
// (PerSourcePenalties). The gateway's connections all come from the
// agent, on the loopback, so anyone's failures there, those of someone
// with a shell on the machine too, would keep everyone out.

// penaltyExemption is the sshd setting that spares the loopback those
// penalties. Someone on the machine can then try to log in from there as
// often as they like.
const penaltyExemption = "PerSourcePenaltyExemptList 127.0.0.1/32,::1/128\n"

// knowsPenalties reports whether the installed sshd knows the option of
// penaltyExemption: one that doesn't refuses to start with it. sshd says
// so without the machine's settings, which may be broken or hold the
// option already.
func (s steps) knowsPenalties(ctx context.Context, sshd string) bool {
	var out bytes.Buffer
	if err := s.runSSHD(ctx, &out, sshd, "-T", "-f", "/dev/null"); err != nil {
		if s.sup != nil {
			s.sup.log.Warn("agent: sshd doesn't say which options it knows, so the gateway isn't exempt from its penalties for failed logins",
				slog.String("error", err.Error()), slog.String("output", keepEnd(out.String(), maxStepOutput)))
		}
		return false
	}
	option, _, _ := strings.Cut(penaltyExemption, " ")
	for line := range strings.Lines(out.String()) {
		if name, _, _ := strings.Cut(strings.TrimSpace(line), " "); strings.EqualFold(name, option) {
			return true
		}
	}
	return false
}
