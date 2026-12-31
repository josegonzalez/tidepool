package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// refusedError is why the agent didn't have a closed host's sshd read its
// settings. They stay, as for an sshd that wasn't seen (errUnseen).
type refusedError struct {
	what string
	why  error
	// more is what to do besides.
	more string
}

// Error fits in what the control server keeps of it, 1024 bytes, whatever
// why says, such as a long AllowUsers: what to do comes last. The agent isn't
// told of a reload by hand, so sshd may have read the settings.
func (e *refusedError) Error() string {
	before := e.what + " once sshd reads its settings, so it wasn't reloaded: "
	after := ". sshd has read them already if it was started, or reloaded by hand, since they changed" + e.more +
		". Until this is fixed the gateway may not get in. Fix it on the host, through the gateway while that works. " +
		"With direct_allowed in its profile the agent has sshd read its settings as they are, if sshd can: that may open passwords, and lets in only whom they allow. " +
		"If the agent can't reload sshd safely, do it by hand after the switch, once sshd -t takes them and they let you and the gateway in"
	why, room := e.why.Error(), maxRefused-len(before)-len(after)
	if len(why) > room {
		const cut = " ... "
		half := (room - len(cut)) / 2
		why = keepStart(why, half) + cut + keepEnd(why, half)
	}
	return before + why + after
}

// maxRefused is the most that a refusedError says.
const maxRefused = 1000

func (e *refusedError) Unwrap() error { return e.why }

func (e *refusedError) Is(target error) bool { return target == errUnseen }

func refused(err error) bool {
	_, ok := errors.AsType[*refusedError](err)
	return ok
}

// saidBy reports whether what err says is in serr, a refusedError, or in the
// reason of it, which that may cut.
func saidBy(serr, err error) bool {
	r, ok := errors.AsType[*refusedError](serr)
	return ok && (strings.Contains(serr.Error(), err.Error()) || strings.Contains(r.why.Error(), err.Error()))
}

// refusal is why sshd may not read a closed host's settings, given what
// onlySettings says of them, nil for nothing.
func refusal(gateway, err error) error {
	_, opens := errors.AsType[*openError](err)
	switch {
	case gateway != nil:
		return &refusedError{what: noLogin(gateway), why: gateway}
	case opens:
		return &refusedError{what: "the gateway isn't the only way in", why: err}
	case errors.Is(err, errNoSSHD):
		err = fmt.Errorf("%w; another process may have that port, or sshd runs in a mount namespace of its own, as with PrivateTmp, where the agent doesn't see it", err)
		fallthrough
	case err != nil:
		return &refusedError{what: "the agent can't tell whether the gateway is still the only way in", why: err,
			more: ". If sshd -t takes the settings and they let you and the gateway in, reload every sshd on port 22 by hand, or start one if none runs. This message stays until the agent can tell"}
	}
	return nil
}

// leftToEnforce reports whether a reload for the note is left to
// onlyInForce, which has checks of its own.
func (s steps) leftToEnforce() bool {
	if s.unchecked {
		return false
	}
	closed, err := s.closed()
	return closed || err != nil
}

// waitsForLogin reports whether no sshd runs, and systemd starts one for a
// login, which reads the settings then whatever the agent does.
func (s steps) waitsForLogin(ctx context.Context) bool {
	systemctl, err := s.sys.LookPath("systemctl")
	return err == nil && !s.sshdRuns(ctx) && s.startsForLogins(ctx, systemctl)
}

// errChanged is that the settings aren't those that were checked.
var errChanged = errors.New("they changed while the agent checked them")

// keepsClosed returns why sshd may not read its settings now, nil when it
// may: the host isn't closed, or the gateway stays the only way in. The
// settings have to be those of stamp, and with closed also when sshd is told.
func (s steps) keepsClosed(ctx context.Context, stamp string) (closed bool, err error) {
	if s.unchecked {
		return false, nil
	}
	closed, err = s.closed()
	if err == nil && !closed {
		return false, nil
	}
	var gateway error
	if err == nil && !s.checked {
		gateway, err = s.closedSettings(ctx)
	}
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	if err == nil && s.settingsStamp() != stamp {
		err = errChanged
	}
	return true, refusal(gateway, err)
}

// mayRead returns why sshd may not be told to read the settings of the
// stamp, which are those right before: they aren't the approved ones.
func (s steps) mayRead(stamp string) error {
	if s.approved == "" || s.approved == stamp {
		return nil
	}
	return refusal(nil, errChanged)
}

// closedSettings is onlySettings with the keys that are in place.
func (s steps) closedSettings(ctx context.Context) (gateway, err error) {
	keys, err := s.sys.ReadFile(SSHCAFile)
	if err != nil {
		return nil, err
	}
	sshd, err := s.sys.LookPath("sshd")
	if err != nil {
		return nil, err
	}
	return s.onlySettings(ctx, sshd, strings.Split(strings.TrimSpace(string(keys)), "\n"))
}
