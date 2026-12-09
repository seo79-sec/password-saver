//go:build windows

package ossec

import (
	"errors"
	"runtime"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard           = user32.NewProc("OpenClipboard")
	procCloseClipboard          = user32.NewProc("CloseClipboard")
	procEmptyClipboard          = user32.NewProc("EmptyClipboard")
	procSetClipboardData        = user32.NewProc("SetClipboardData")
	procGetClipboardData        = user32.NewProc("GetClipboardData")
	procRegisterClipboardFormat = user32.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc             = kernel32.NewProc("GlobalAlloc")
	procGlobalFree              = kernel32.NewProc("GlobalFree")
	procGlobalLock              = kernel32.NewProc("GlobalLock")
	procGlobalUnlock            = kernel32.NewProc("GlobalUnlock")
	procGlobalSize              = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory           = kernel32.NewProc("RtlMoveMemory")

	clipboardMu           sync.Mutex
	clipboardFormatsOnce  sync.Once
	fmtExcludeFromMonitor uint32
	fmtCanIncludeHistory  uint32
	fmtCanUploadToCloud   uint32
)

func registerPrivacyClipboardFormats() {
	clipboardFormatsOnce.Do(func() {
		reg := func(name string) uint32 {
			ptr, err := windows.UTF16PtrFromString(name)
			if err != nil {
				return 0
			}
			r, _, _ := procRegisterClipboardFormat.Call(uintptr(unsafe.Pointer(ptr)))
			return uint32(r)
		}
		fmtExcludeFromMonitor = reg("ExcludeClipboardContentFromMonitorProcessing")
		fmtCanIncludeHistory = reg("CanIncludeInClipboardHistory")
		fmtCanUploadToCloud = reg("CanUploadToCloudClipboard")
	})
}

func openClipboardWithRetry() error {
	for i := 0; i < 6; i++ {
		r, _, _ := procOpenClipboard.Call(0)
		if r != 0 {
			return nil
		}
		time.Sleep(15 * time.Millisecond)
	}
	return errors.New("не удалось открыть буфер обмена Windows")
}

func setGlobalBytes(format uint32, data []byte) error {
	if format == 0 || len(data) == 0 {
		return nil
	}
	hMem, _, callErr := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if hMem == 0 {
		return callErr
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return lockErr
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	runtime.KeepAlive(data)
	procGlobalUnlock.Call(hMem)

	res, _, setErr := procSetClipboardData.Call(uintptr(format), hMem)
	if res == 0 {
		procGlobalFree.Call(hMem)
		return setErr
	}
	return nil
}

// CopySecretToClipboard writes text to the Windows clipboard and attaches the
// official Windows privacy formats so Clipboard History (Win+V), clipboard
// monitors, and Windows Cloud Clipboard do not persist the secret.
func CopySecretToClipboard(text string) error {
	clipboardMu.Lock()
	defer clipboardMu.Unlock()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	registerPrivacyClipboardFormats()
	if err := openClipboardWithRetry(); err != nil {
		return err
	}
	defer procCloseClipboard.Call()

	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return err
	}

	encoded := utf16.Encode([]rune(text))
	encoded = append(encoded, 0)
	byteLen := len(encoded) * 2
	raw := make([]byte, byteLen)
	for i, u := range encoded {
		raw[i*2] = byte(u)
		raw[i*2+1] = byte(u >> 8)
	}
	defer clear(raw)
	defer clear(encoded)

	if err := setGlobalBytes(cfUnicodeText, raw); err != nil {
		return err
	}
	// Best-effort privacy markers (standard DWORD values per Microsoft docs).
	zeroDWORD := []byte{0, 0, 0, 0}
	oneDWORD := []byte{1, 0, 0, 0}
	_ = setGlobalBytes(fmtExcludeFromMonitor, oneDWORD)
	_ = setGlobalBytes(fmtCanIncludeHistory, zeroDWORD)
	_ = setGlobalBytes(fmtCanUploadToCloud, zeroDWORD)
	return nil
}

// ClearSecretFromClipboardIfUnchanged empties the Windows clipboard ONLY if its
// current CF_UNICODETEXT content still matches expected.
func ClearSecretFromClipboardIfUnchanged(expected string) (bool, error) {
	clipboardMu.Lock()
	defer clipboardMu.Unlock()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := openClipboardWithRetry(); err != nil {
		return false, err
	}
	defer procCloseClipboard.Call()

	hData, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hData == 0 {
		return false, nil
	}
	size, _, _ := procGlobalSize.Call(hData)
	if size < 2 || size > 1<<20 {
		return false, nil
	}
	ptr, _, _ := procGlobalLock.Call(hData)
	if ptr == 0 {
		return false, nil
	}
	u16Len := int(size / 2)
	u16Slice := make([]uint16, u16Len)
	defer clear(u16Slice)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&u16Slice[0])), ptr, uintptr(u16Len*2))
	procGlobalUnlock.Call(hData)
	end := 0
	for end < len(u16Slice) && u16Slice[end] != 0 {
		end++
	}
	current := string(utf16.Decode(u16Slice[:end]))

	if current != expected {
		return false, nil
	}
	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return false, err
	}
	return true, nil
}
