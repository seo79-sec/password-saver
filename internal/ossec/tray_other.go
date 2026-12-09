//go:build !windows

package ossec

// StartSystemTray is only supported on Windows.
func StartSystemTray(tooltip string, cb TrayCallbacks) (func(), error) {
	return nil, ErrUnsupported
}
