//go:build !windows

package ossec

func StartSessionLockMonitor(_ func(reason string)) func() {
	return func() {}
}
