package ossec

import "errors"

var (
	// ErrUnsupported indicates the current platform does not expose this native OS hardening API.
	ErrUnsupported = errors.New("os security feature unsupported on this platform")
	// ErrWindowNotFound indicates no top-level window owned by the current process matched.
	ErrWindowNotFound = errors.New("application window not found")
)
