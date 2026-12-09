package ossec

import "errors"

var (
	// ErrUnsupported indicates the current platform does not expose this native OS hardening API.
	ErrUnsupported = errors.New("os security feature unsupported on this platform")
	// ErrWindowNotFound indicates no top-level window owned by the current process matched.
	ErrWindowNotFound = errors.New("application window not found")
	// ErrTrayUnavailable indicates the Windows taskbar/notification area is absent in this session.
	ErrTrayUnavailable = errors.New("windows system tray unavailable in this session")
)
