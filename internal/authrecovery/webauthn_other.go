//go:build !windows

package authrecovery

// WebAuthnRegistration contains the credential and optional initial PRF output.
type WebAuthnRegistration struct {
	DeviceBound   bool
	CredentialID  []byte
	AAGUIDHex     string
	UsedTransport uint32
	PRFEnabled    bool
	PRFOutput     []byte
}

func ProbeWebAuthn() WebAuthnCapabilities {
	return WebAuthnCapabilities{Authenticators: []AuthenticatorInfo{}}
}

func RegisterWebAuthnPRF(hwnd uintptr, rpID, userDisplayName string, userID, prfSalt []byte, attachment uint32) (*WebAuthnRegistration, error) {
	return nil, ErrPlatformUnsupported
}

func AssertWebAuthnPRF(hwnd uintptr, rpID string, credentialID, prfSalt []byte) ([]byte, error) {
	return nil, ErrPlatformUnsupported
}

func AssertWindowsHelloPRF(hwnd uintptr, rpID string, credentialID, prfSalt []byte) ([]byte, error) {
	return nil, ErrPlatformUnsupported
}
