package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// OpenFingerprintEnrollment delegates enrollment to Windows. No biometric
// samples or enrollment result are passed to the vault.
func (a *App) OpenFingerprintEnrollment() error {
	if a.IsLocked() {
		return errors.New("хранилище заблокировано")
	}
	uri, err := windows.UTF16PtrFromString("ms-settings:signinoptions-launchfingerprintenrollment")
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, nil, uri, nil, nil, windows.SW_SHOWNORMAL)
}
