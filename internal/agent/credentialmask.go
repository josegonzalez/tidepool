package agent

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// The owner's home credentials (§7.9.6.1) are masked in what the template's
// scripts say (§7.20.1, masker.withCredentials). A credential is often a file of settings, which a script
// prints a part of, or a keytab, which it may print encoded, so its likely
// parts are masked too.

// minCredentialPart is the shortest line of a credential, or value in one,
// that is masked by itself: a shorter one may be an ordinary word.
const minCredentialPart = 8

// base64Line is how long the lines are that base64(1) prints.
const base64Line = 76

// urlPasswordRE finds the password in a URL.
var urlPasswordRE = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]*:([^\s/]+)@`)

// credentialValues are the texts to mask for a home credential: the whole of
// one that is text, its lines, the value after a line's first "=" or ":", the
// password of a URL in it, as written and decoded, and the base64 form of the
// whole.
func credentialValues(v []byte) []string {
	var out []string
	if maskable(v) {
		text := string(v)
		out = append(out, text)
		part := func(s string) {
			for _, s := range []string{strings.TrimSpace(s), strings.Trim(strings.TrimSpace(s), `"'`)} {
				if len(s) >= minCredentialPart {
					out = append(out, s)
				}
			}
		}
		for line := range strings.Lines(text) {
			part(line)
			if i := strings.IndexAny(line, "=:"); i >= 0 {
				part(line[i+1:])
			}
		}
		for _, m := range urlPasswordRE.FindAllStringSubmatch(text, -1) {
			out = append(out, m[1])
			if decoded, err := url.PathUnescape(m[1]); err == nil {
				out = append(out, decoded)
			}
		}
	}
	for _, v := range [][]byte{v, bytes.TrimSpace(v)} {
		if len(v) < minMasked {
			continue
		}
		// Without the padding, as some leave it out.
		enc := base64.RawStdEncoding.EncodeToString(v)
		out = append(out, enc)
		if len(enc) <= base64Line {
			continue
		}
		for line := range slices.Chunk([]byte(enc), base64Line) {
			if len(line) >= minCredentialPart {
				out = append(out, string(line))
			}
		}
	}
	return worthMasking(out)
}

// rememberCredentials keeps the network home's credentials for masking, in
// memory only, also once they were changed or removed: a home that is
// mounted may still use them. The oldest go once they hold more than
// maxSeen.
func (o *ownerSteps) rememberCredentials(nh *gen.AgentNetworkHome) {
	if o == nil || nh == nil || len(nh.CredentialValues) == 0 {
		return
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	for _, v := range nh.CredentialValues {
		if i := slices.IndexFunc(o.creds, func(c heldCredential) bool { return bytes.Equal(c.value, v) }); i >= 0 {
			c := o.creds[i]
			o.creds = append(slices.Delete(o.creds, i, i+1), c)
			continue
		}
		o.creds = append(o.creds, heldCredential{value: slices.Clone(v), masks: credentialValues(v)})
	}
	size := 0
	for i := len(o.creds) - 1; i >= 0; i-- {
		if size += len(o.creds[i].value); size > maxSeen {
			o.creds = slices.Clone(o.creds[i+1:])
			break
		}
	}
}

// heldCredential is a home credential and what is masked for it.
type heldCredential struct {
	value []byte
	masks []string
}

// withCredentials adds what is masked for the home credentials remembered.
func (o *ownerSteps) withCredentials(values []string) []string {
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	if len(o.creds) == 0 {
		return values
	}
	for _, c := range o.creds {
		values = append(values, c.masks...)
	}
	return worthMasking(values)
}
