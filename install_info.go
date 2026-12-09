package main

import (
	"os"
	"path/filepath"
)

type WindowsInstallInfo struct {
	Directory string `json:"directory"`
	Installed bool   `json:"installed"`
}

func (a *App) GetWindowsInstallInfo() (WindowsInstallInfo, error) {
	exe, err := os.Executable()
	if err != nil {
		return WindowsInstallInfo{}, err
	}
	return WindowsInstallInfo{
		Directory: filepath.Dir(exe),
		Installed: isInstalledWindowsExecutable(exe),
	}, nil
}

func (a *App) OpenWindowsInstalledApps() error {
	info, err := a.GetWindowsInstallInfo()
	if err != nil {
		return err
	}
	if !info.Installed {
		return os.ErrNotExist
	}
	return openWindowsInstalledApps()
}
