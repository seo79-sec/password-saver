package hello

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Device scopes an opt-in preference to this installation and Windows user.
// The digest is an identifier. It is never used as an encryption key.
func Device() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", err
	}
	defer key.Close()
	machine, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return "", err
	}
	if machine == "" {
		return "", errors.New("Не удалось определить установку Windows")
	}
	sum := sha256.Sum256([]byte("PasswordSaver/Hello/actions/v1\x00" + machine + "\x00" + user.User.Sid.String()))
	return hex.EncodeToString(sum[:]), nil
}
