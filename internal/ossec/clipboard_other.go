//go:build !windows

package ossec

func CopySecretToClipboard(_ string) error {
	return ErrUnsupported
}

func ClearSecretFromClipboardIfUnchanged(_ string) (bool, error) {
	return false, ErrUnsupported
}
