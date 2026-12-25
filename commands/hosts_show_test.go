package commands

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

func TestTrustText(t *testing.T) {
	t.Parallel()
	ok, failed, why := gen.HostCaTrustOk, gen.HostCaTrustFailed, "no sshd"
	yes, no, file := true, false, "/etc/ssh/corp.pub"
	for want, h := range map[string]gen.Host{
		"not reported":    {},
		"trusted by sshd": {CaTrust: &ok, CaTrustMatchBlock: &no},
		"trusted by sshd, except logins of a Match block that uses another file":      {CaTrust: &ok, CaTrustMatchBlock: &yes},
		"trusted by sshd, except logins of a Match block that uses /etc/ssh/corp.pub": {CaTrust: &ok, CaTrustMatchBlock: &yes, CaTrustMatchFile: &file},
		"not trusted by sshd":          {CaTrust: &failed},
		"not trusted by sshd: no sshd": {CaTrust: &failed, CaTrustError: &why},
	} {
		if got := trustText(h); got != want {
			t.Errorf("trustText = %q, want %q", got, want)
		}
	}
}
