package commands

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

func TestHostWarningText(t *testing.T) {
	t.Parallel()
	warning := "add a line"
	if got := hostText(gen.Host{Mode: gen.HostModeAgent, SshdWarning: &warning}); !strings.Contains(got, "\nWarning:      add a line") {
		t.Errorf("hostText = %q", got)
	}
	if got := hostText(gen.Host{Mode: gen.HostModeAgent}); strings.Contains(got, "Warning") {
		t.Errorf("without one = %q", got)
	}
}

func TestCertNamesText(t *testing.T) {
	t.Parallel()
	host, login, yes, why, lines := gen.HostCertificateNamesHost, gen.HostCertificateNamesLogin, true, "a Match block", []string{"one", "two"}
	for want, h := range map[string]gen.Host{
		"for this host alone. It refuses every login of the gateway's until": {CertificateNames: &host},
		"for this host alone": {Mode: gen.HostModeAgent, CertificateNames: &login, CertificateNamesApplied: &yes},
		"so root on another host may get in to this one: a Match block":                     {Mode: gen.HostModeAgent, CertificateNames: &login, CertificateNamesError: &why},
		"until its agent has had sshd take only its own":                                    {Mode: gen.HostModeAgent, CertificateNames: &login},
		"after):\n  one\n  two\nThen run: tidepool hosts edit web --certificate-names host": {Name: "web", CertificateNames: &login},
	} {
		h.PrincipalsLines = &lines
		if got := hostText(h); !strings.Contains(got, "\nCertificates: ") || !strings.Contains(got, want) {
			t.Errorf("%q doesn't say %q", got, want)
		}
	}
	if got := hostText(gen.Host{}); strings.Contains(got, "Certificates") {
		t.Errorf("a deregistered host's = %q", got)
	}
}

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
