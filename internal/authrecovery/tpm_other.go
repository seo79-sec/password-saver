//go:build !windows

package authrecovery

func ProbeWindowsTPM() bool { return false }

func SealWithTPM(profileID [ProfileIDSize]byte, keyName string, recoverySecret []byte, label string) (*Wrapper, error) {
	return nil, ErrPlatformUnsupported
}

func OpenWithTPM(w *Wrapper, expectedProfileID [ProfileIDSize]byte) ([]byte, error) {
	return nil, ErrPlatformUnsupported
}

func DeleteTPMKey(keyName string) error {
	return ErrPlatformUnsupported
}
