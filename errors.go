package haproxy

import (
	"errors"
	"fmt"
	"strings"
)

// Error classes. Every error the package returns wraps one of them, so
// callers can use errors.Is without parsing messages.
var (
	// ErrInvalid: the model, a file or a request is not acceptable; nothing
	// was changed.
	ErrInvalid = errors.New("haproxy: invalid")
	// ErrUnsupported: the installed HAProxy or the platform lacks something
	// the request needs.
	ErrUnsupported = errors.New("haproxy: unsupported")
	// ErrDenied: the operating system or HAProxy refused for lack of
	// permission (for example a stats socket below level admin).
	ErrDenied = errors.New("haproxy: permission denied")
	// ErrConflict: the request contradicts the current state, for example
	// two routes with the same match.
	ErrConflict = errors.New("haproxy: conflict")
	// ErrNotFound: a named proxy, server or file does not exist.
	ErrNotFound = errors.New("haproxy: not found")
	// ErrBusy: another activation is in progress.
	ErrBusy = errors.New("haproxy: busy")
	// ErrUnavailable: HAProxy or its socket cannot be reached.
	ErrUnavailable = errors.New("haproxy: unavailable")
	// ErrIndeterminate: the outcome is not known; observe before retrying.
	ErrIndeterminate = errors.New("haproxy: outcome unknown")
	// ErrPartial: a change failed after some of it took effect; the error
	// says what is now in place.
	ErrPartial = errors.New("haproxy: partially applied")
)

// Problem is one reason a model was refused.
type Problem struct {
	// Field locates the value, e.g. "frontends[0].routes[2].path_prefix".
	Field string
	// Message says what is wrong with it.
	Message string
}

func (p Problem) String() string { return p.Field + ": " + p.Message }

// ValidationError lists every problem found in a model. It wraps
// ErrInvalid, or ErrConflict when every problem is a conflict.
type ValidationError struct {
	// Problems, in the order of the fields in the model.
	Problems []Problem
	conflict bool
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString("haproxy: invalid configuration: ")
	for i, p := range e.Problems {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(p.String())
	}
	return b.String()
}

// Unwrap returns the error class.
func (e *ValidationError) Unwrap() error {
	if e.conflict {
		return ErrConflict
	}
	return ErrInvalid
}

// OpError is the error of one operation on HAProxy.
type OpError struct {
	// Op names the operation, e.g. "check", "reload", "set server state".
	Op string
	// Detail is HAProxy's own message (alerts of a check, the answer of
	// the socket), trimmed.
	Detail string
	// Err is the error class, possibly wrapping a system error.
	Err error
}

func (e *OpError) Error() string {
	s := "haproxy: " + e.Op
	if e.Err != nil {
		s += ": " + strings.TrimPrefix(e.Err.Error(), "haproxy: ")
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	return s
}

// Unwrap returns the underlying error.
func (e *OpError) Unwrap() error { return e.Err }

func opErr(op string, class error, detail string, cause error) error {
	err := class
	if cause != nil {
		err = fmt.Errorf("%w: %w", class, cause)
	}
	return &OpError{Op: op, Detail: strings.TrimSpace(detail), Err: err}
}
