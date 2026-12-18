package gateway

import (
	"regexp"
	"slices"
	"strconv"
)

// TODO(#38): use vms.Login and vms.Principal once #143 merges, and drop
// these copies. They give the same results, reserved names included.

// loginRE is a username that can be a server account as it is.
var loginRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// uidLoginRE is the form of the fallback logins, u and a UID, which a
// username can't take as it is: u10005 could be another user's.
var uidLoginRE = regexp.MustCompile(`^u[0-9]+$`)

// reservedLogins are account names a server's image already uses, which
// a user's account can't take.
var reservedLogins = []string{
	"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data",
	"backup", "list", "irc", "gnats", "nobody", "nogroup", "sshd", "syslog", "messagebus", "systemd-network",
	"systemd-resolve", "systemd-timesync", "systemd-journal", "systemd-coredump", "_apt", "polkitd", "uuidd",
	"tcpdump", "landscape", "pollinate", "lxd", "dnsmasq", "chrony", "ntp", "postfix", "operator", "adm",
	"halt", "shutdown", "ftp", "ubuntu", "debian", "admin", "ec2-user", "centos", "fedora", "core", "alpine",
	"rocky", "almalinux", "opc", "cloud-user", "docker", "wheel", "sudo", "staff", "users", "tidepool",
}

// Login is the account a user has on servers (§7.9.2): their username
// when it is a valid account name that isn't reserved and doesn't have
// the form u<number>, otherwise u and their UID.
func Login(username string, uid int) string {
	if loginRE.MatchString(username) && !slices.Contains(reservedLogins, username) && !uidLoginRE.MatchString(username) {
		return username
	}
	return "u" + strconv.Itoa(uid)
}

// CertPrincipal is the principal the gateway's certificate names to log
// in to login on server vmID. Each account's principals file on the
// server lists only this line, so a certificate is good for one account
// on one server (§7.11.3).
func CertPrincipal(vmID, login string) string { return "tidepool:" + vmID + ":" + login }
