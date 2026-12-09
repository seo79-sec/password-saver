package ossec

// TrayCallbacks defines actions triggered from the native OS system tray icon.
type TrayCallbacks struct {
	OnOpen func()
	OnLock func()
	OnQuit func()
}
