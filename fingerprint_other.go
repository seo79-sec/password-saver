//go:build !windows

package main

import "errors"

func (a *App) OpenFingerprintEnrollment() error {
	return errors.New("регистрация отпечатка доступна только в Windows")
}
