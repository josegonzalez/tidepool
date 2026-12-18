package vms

import (
	"fmt"
	"regexp"
	"slices"
)

// loginRE is a portable Linux login name: what useradd takes everywhere.
var loginRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// reservedLogins are names images use for their own accounts, which a
// user's account must not take.
var reservedLogins = []string{
	"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data",
	"backup", "list", "irc", "gnats", "nobody", "nogroup", "sshd", "syslog", "messagebus", "systemd-network",
	"systemd-resolve", "systemd-timesync", "systemd-journal", "systemd-coredump", "_apt", "polkitd", "uuidd",
	"tcpdump", "landscape", "pollinate", "lxd", "dnsmasq", "chrony", "ntp", "postfix", "operator", "adm",
	"halt", "shutdown", "ftp", "ubuntu", "debian", "admin", "ec2-user", "centos", "fedora", "core", "alpine",
	"rocky", "almalinux", "opc", "cloud-user", "docker", "wheel", "sudo", "staff", "users", "tidepool",
}

// Login is the account name a user has on their servers (§7.9.2): their
// username when it is a portable login name that no image account uses,
// otherwise u<uid>. A username shaped like u<digits> is another user's
// fallback, so it takes its own. Tidepool decides it, never the agent,
// and the gateway connects as it (§7.11.3).
func Login(username string, uid int) string {
	fallback := fmt.Sprintf("u%d", uid)
	if loginRE.MatchString(username) && !slices.Contains(reservedLogins, username) && !fallbackRE.MatchString(username) {
		return username
	}
	return fallback
}

// fallbackRE is Login's fallback shape.
var fallbackRE = regexp.MustCompile(`^u[0-9]+$`)

// Principal is the principal of the SSH certificate that logs in as
// login on the server with the id (§7.11.3): the server's sshd takes it
// for that account only, so a certificate works on one server.
func Principal(vmID, login string) string { return "tidepool:" + vmID + ":" + login }
