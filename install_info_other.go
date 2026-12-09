//go:build !windows

package main

import "errors"

func isInstalledWindowsExecutable(string) bool { return false }

func openWindowsInstalledApps() error {
	return errors.New("installed apps are only available on Windows")
}
