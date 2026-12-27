// Package directname is the name that certificates for direct logins to a
// registered host have (PRD §7.35.4), as the control server signs it and the
// host's agent lets it in.
package directname

import (
	"errors"
	"regexp"
)

// part is what each part of the name may be: none has the colon that
// separates them, or anything sshd's files read otherwise.
var part = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)

// ErrInvalid means a part can't be in a name.
var ErrInvalid = errors.New("directname: not a valid host, login or lease")

// Principal is the name of a certificate for the login on the host with
// the id, under the lease. It never equals one of the gateway's, which start
// with tidepool:host:.
func Principal(host, login, lease string) (string, error) {
	for _, p := range []string{host, login, lease} {
		if !part.MatchString(p) {
			return "", ErrInvalid
		}
	}
	return "tidepool:direct:" + host + ":" + login + ":" + lease, nil
}
