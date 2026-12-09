package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const uninstallRegistryKey = `Software\Microsoft\Windows\CurrentVersion\Uninstall\PasswordSaver`

func isInstalledWindowsExecutable(exe string) bool {
	key, err := registry.OpenKey(registry.CURRENT_USER, uninstallRegistryKey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer key.Close()
	dir, _, err := key.GetStringValue("InstallLocation")
	if err != nil || !filepath.IsAbs(dir) ||
		!strings.EqualFold(filepath.Clean(exe), filepath.Join(dir, "password-saver.exe")) {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "uninstall.exe"))
	return err == nil && info.Mode().IsRegular()
}

func openWindowsInstalledApps() error {
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("open"),
		windows.StringToUTF16Ptr("ms-settings:appsfeatures"), nil, nil, windows.SW_SHOWNORMAL)
}
