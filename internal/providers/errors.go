package providers

import (
	"errors"
	"fmt"
)

var (
	// ErrUnsupported means the provider doesn't support the mode: a
	// script exited 64 (EX_USAGE). It doesn't count against the
	// provider's health, and isn't retried.
	ErrUnsupported = errors.New("providers: the provider doesn't support the mode")
	// ErrUnknownProvider means no provider has the name.
	ErrUnknownProvider = errors.New("providers: no provider has the name")
	// ErrInvalidMode means the request's mode isn't one of Modes.
	ErrInvalidMode = errors.New("providers: unknown mode")
)

// Kind is why a call failed.
type Kind string

// The kinds of failure.
const (
	// KindUnsupported is ErrUnsupported.
	KindUnsupported Kind = "unsupported"
	// KindStart means the provider couldn't be started, such as a
	// script that is missing or not executable.
	KindStart Kind = "start"
	// KindExit means a script exited with a status other than 0 or 64. It
	// may have done part of what was asked (Error.MadeNothing).
	KindExit Kind = "exit"
	// KindTimeout means the call ran past its timeout and was stopped.
	KindTimeout Kind = "timeout"
	// KindCancelled means the caller cancelled the call, such as a job
	// stopped at shutdown. It says nothing about the provider.
	KindCancelled Kind = "cancelled"
	// KindResponse means the response wasn't valid: not JSON, too large,
	// or a result that doesn't fit the mode; or that the outputs of an
	// OpenTofu module that was applied couldn't be read. The provider may
	// have done what was asked.
	KindResponse Kind = "response"
)

// Error is a failed call.
type Error struct {
	Provider string
	Mode     Mode
	Kind     Kind
	// ExitCode is the script's exit status, for KindExit and
	// KindUnsupported; -1 when it was killed.
	ExitCode int
	// Stderr is what the provider wrote to stderr, cut to its last
	// MaxStderr bytes, for the progress log. It is the provider's own
	// text and may hold anything the provider printed.
	Stderr string
	// SupportUnknown marks a call that failed before it was known whether
	// the provider supports the mode, as when an OpenTofu module couldn't
	// be fetched: the provider did nothing, and may not have the mode.
	SupportUnknown bool
	// Untouched marks a call that is known to have made nothing, though
	// its Kind doesn't say so: a script's own word for it (exit 73), or an
	// OpenTofu run that stopped before its apply, or whose apply left
	// nothing in the state.
	Untouched bool
	// Err is the underlying error.
	Err error
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("provider %s: %s: ", e.Provider, e.Mode)
	switch e.Kind {
	case KindUnsupported:
		return msg + "the mode isn't supported"
	case KindExit:
		return msg + fmt.Sprintf("exited with status %d", e.ExitCode)
	case KindTimeout:
		return msg + "timed out"
	case KindCancelled:
		return msg + "cancelled"
	}
	return msg + e.Err.Error()
}

// MadeNothing reports whether a failed call to make something is sure to
// have made nothing: the provider doesn't support the mode, couldn't be
// started, or said so (Untouched, SupportUnknown). Any other failure, a
// script's ordinary exit among them, may have come after it was made.
func (e *Error) MadeNothing() bool {
	return e.Kind == KindUnsupported || e.Kind == KindStart || e.SupportUnknown || e.Untouched
}

// Unwrap returns the underlying error; ErrUnsupported for
// KindUnsupported.
func (e *Error) Unwrap() error { return e.Err }

// Degrades reports whether the failure counts against the provider's
// health (§7.3.4): every failure except an unsupported mode and a call
// the caller cancelled.
func (e *Error) Degrades() bool { return e.Kind != KindUnsupported && e.Kind != KindCancelled }

// MaxStderr is how much of a provider's stderr is kept: the last bytes,
// after a marker saying the rest was cut.
const MaxStderr = 64 << 10
