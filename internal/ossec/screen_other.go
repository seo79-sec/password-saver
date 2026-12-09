//go:build !windows

package ossec

func Supported() bool { return false }

func SetScreenCaptureProtection(_ string, _ bool) error {
	return ErrUnsupported
}
