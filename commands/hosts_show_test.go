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
		"for this host alone, but its agent says: a Match block\nIt refuses every login of the gateway's until its sshd_config has these lines, above any Match block (check that sshd -t takes them and that you and the gateway can still get in, then reload sshd):\n  one\n  two": {Mode: gen.HostModeAgent, CertificateNames: &host, CertificateNamesError: &why},
		"for this host alone": {Mode: gen.HostModeAgent, CertificateNames: &login, CertificateNamesApplied: &yes},
		"so root on another host may get in to this one: a Match block":                                {Mode: gen.HostModeAgent, CertificateNames: &login, CertificateNamesError: &why},
		"until its agent has had sshd take only its own":                                               {Mode: gen.HostModeAgent, CertificateNames: &login},
		"then reload sshd):\n  one\n  two\nThen run: tidepool hosts edit web --certificate-names host": {Name: "web", CertificateNames: &login},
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

func TestDirectText(t *testing.T) {
	t.Parallel()
	address, port, why := "2001:db8::5", 2222, "a ForceCommand"
	reason := func(r gen.HostDirectReason) *gen.HostDirectReason { return &r }
	for want, d := range map[string]gen.HostDirect{
		"\nDirect:       with certificates from Tidepool, at [2001:db8::5]:2222; the host itself records them, and whoever logs in with a shell can avoid that": {Address: &address, Port: &port, Available: true},
		"no logins with certificates from Tidepool: no admin has set an address for them (tidepool hosts edit web --direct-address <address>)":                  {Reason: reason(gen.HostDirectReasonNoAddress)},
		"no logins with certificates from Tidepool at [2001:db8::5]:2222: its agent couldn't have its sshd take them: a ForceCommand": {Address: &address, Port: &port,
			Reason: reason(gen.HostDirectReasonFailed), Error: &why},
		"[2001:db8::5]:2222: this Tidepool issues no certificates for direct logins": {Address: &address, Port: &port, Reason: reason(gen.HostDirectReasonOff)},
		"from Tidepool: something new": {Reason: reason("something new")},
	} {
		if got := hostText(gen.Host{Name: "web", Direct: &d}); !strings.Contains(got, want) {
			t.Errorf("%q doesn't say %q", got, want)
		}
	}
	for _, h := range []gen.Host{{}, {Direct: &gen.HostDirect{Reason: reason(gen.HostDirectReasonOff)}}} {
		if got := hostText(h); strings.Contains(got, "Direct") {
			t.Errorf("%q speaks of direct logins", got)
		}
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
