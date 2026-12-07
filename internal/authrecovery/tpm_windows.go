//go:build windows

package authrecovery

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	tpmProviderName      = "Microsoft Platform Crypto Provider"
	ncryptPadOAEPFlag    = 0x00000004
	ncryptOverwriteFlag  = 0x00000080
	ntStatusKeyNotFound  = uint32(0x80090016) // NTE_BAD_KEYSET
	ntStatusNotFound     = uint32(0x80090011) // NTE_NOT_FOUND
	tpmRSAAlgorithm      = "RSA"
	tpmSHA256Algorithm   = "SHA256"
)

var (
	ncryptDLL                 = syscall.NewLazyDLL("ncrypt.dll")
	procNCryptOpenProvider    = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procNCryptCreatePersisted = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procNCryptOpenKey         = ncryptDLL.NewProc("NCryptOpenKey")
	procNCryptFinalizeKey     = ncryptDLL.NewProc("NCryptFinalizeKey")
	procNCryptEncrypt         = ncryptDLL.NewProc("NCryptEncrypt")
	procNCryptDecrypt         = ncryptDLL.NewProc("NCryptDecrypt")
	procNCryptDeleteKey       = ncryptDLL.NewProc("NCryptDeleteKey")
	procNCryptFreeObject      = ncryptDLL.NewProc("NCryptFreeObject")
)

type bcryptOAEPPaddingInfo struct {
	pszAlgId *uint16
	pbLabel  *byte
	cbLabel  uint32
}

// ProbeWindowsTPM checks whether Microsoft Platform Crypto Provider (TPM 2.0)
// is available on this Windows host.
func ProbeWindowsTPM() bool {
	if err := ncryptDLL.Load(); err != nil {
		return false
	}
	var hProv uintptr
	st, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(utf16Ptr(tpmProviderName))), 0)
	if st != 0 {
		return false
	}
	procNCryptFreeObject.Call(hProv)
	return true
}

// SealWithTPM creates a persisted hardware TPM 2.0 RSA-2048 key in Microsoft
// Platform Crypto Provider and wraps the 32-byte recoverySecret using
// RSA-OAEP-SHA256 with the profileID bound into the OAEP label.
//
// SECURITY NOTE (Stage 1 research): Without interactive UI protection or a
// separate TPM UsageAuth PIN, any process running under the same unlocked
// Windows user session can invoke NCryptDecrypt. This protects against offline
// disk theft (bound to this PC's TPM 2.0) but does NOT substitute for
// hardware-enforced User Verification (WebAuthn PRF / Windows Hello PIN / FIDO2 touch).
func SealWithTPM(profileID [ProfileIDSize]byte, keyName string, recoverySecret []byte, label string) (*Wrapper, error) {
	if profileID == [ProfileIDSize]byte{} || strings.TrimSpace(keyName) == "" || len(recoverySecret) != SecretSize {
		return nil, ErrInvalidSecret
	}
	var hProv uintptr
	st, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(utf16Ptr(tpmProviderName))), 0)
	if st != 0 {
		return nil, ErrDeviceUnavailable
	}
	defer procNCryptFreeObject.Call(hProv)

	var hKey uintptr
	st, _, _ = procNCryptCreatePersisted.Call(
		hProv,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(utf16Ptr(tpmRSAAlgorithm))),
		uintptr(unsafe.Pointer(utf16Ptr(keyName))),
		0,
		ncryptOverwriteFlag,
	)
	if st != 0 {
		return nil, fmt.Errorf("tpm create key failed: 0x%08x", uint32(st))
	}
	defer procNCryptFreeObject.Call(hKey)

	st, _, _ = procNCryptFinalizeKey.Call(hKey, 0)
	if st != 0 {
		return nil, fmt.Errorf("tpm finalize key failed: 0x%08x", uint32(st))
	}

	// Bind profileID inside the RSA-OAEP-SHA256 plaintext (48 bytes <= 190B OAEP max)
	// with empty OAEP label for full compatibility across AMD fTPM, Intel PTT, and discrete TPM 2.0.
	payload := make([]byte, ProfileIDSize+SecretSize)
	copy(payload[:ProfileIDSize], profileID[:])
	copy(payload[ProfileIDSize:], recoverySecret)
	defer clear(payload)

	pad := bcryptOAEPPaddingInfo{
		pszAlgId: utf16Ptr(tpmSHA256Algorithm),
	}
	var cbResult uint32
	st, _, _ = procNCryptEncrypt.Call(
		hKey,
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		uintptr(unsafe.Pointer(&pad)),
		0, 0,
		uintptr(unsafe.Pointer(&cbResult)),
		ncryptPadOAEPFlag,
	)
	if st != 0 || cbResult == 0 {
		return nil, fmt.Errorf("tpm encrypt size failed: 0x%08x", uint32(st))
	}
	ct := make([]byte, cbResult)
	st, _, _ = procNCryptEncrypt.Call(
		hKey,
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		uintptr(unsafe.Pointer(&pad)),
		uintptr(unsafe.Pointer(&ct[0])), uintptr(len(ct)),
		uintptr(unsafe.Pointer(&cbResult)),
		ncryptPadOAEPFlag,
	)
	if st != 0 {
		return nil, fmt.Errorf("tpm encrypt failed: 0x%08x", uint32(st))
	}

	return &Wrapper{
		Format:          WrapperFormat,
		Version:         WrapperVersion,
		ProfileID:       hex.EncodeToString(profileID[:]),
		Method:          MethodWindowsTPMCNG,
		AuthenticatorID: tpmProviderName,
		CredentialID:    base64.RawURLEncoding.EncodeToString([]byte(keyName)),
		Label:           sanitizeLabel(label),
		WrappedSecret:   base64.StdEncoding.EncodeToString(ct[:cbResult]),
		CreatedAt:       time.Now().Unix(),
	}, nil
}

// OpenWithTPM unwraps recoverySecret inside the physical Windows TPM 2.0 using
// the persisted key named in w.CredentialID and verifying expectedProfileID via
// the RSA-OAEP-SHA256 label.
func OpenWithTPM(w *Wrapper, expectedProfileID [ProfileIDSize]byte) ([]byte, error) {
	if err := ValidateWrapper(w, expectedProfileID); err != nil {
		return nil, err
	}
	if w.Method != MethodWindowsTPMCNG {
		return nil, ErrAuthRecoveryInvalid
	}
	keyNameBytes, err := base64.RawURLEncoding.Strict().DecodeString(w.CredentialID)
	if err != nil || len(keyNameBytes) == 0 {
		return nil, ErrAuthRecoveryInvalid
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(w.WrappedSecret)
	if err != nil || len(ct) == 0 {
		return nil, ErrAuthRecoveryInvalid
	}

	var hProv uintptr
	st, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(utf16Ptr(tpmProviderName))), 0)
	if st != 0 {
		return nil, ErrDeviceUnavailable
	}
	defer procNCryptFreeObject.Call(hProv)

	var hKey uintptr
	st, _, _ = procNCryptOpenKey.Call(
		hProv,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(utf16Ptr(string(keyNameBytes)))),
		0, 0,
	)
	if st != 0 {
		code := uint32(st)
		if code == ntStatusKeyNotFound || code == ntStatusNotFound {
			return nil, ErrCredentialNotFound
		}
		return nil, ErrAuthRecoveryInvalid
	}
	defer procNCryptFreeObject.Call(hKey)

	pad := bcryptOAEPPaddingInfo{
		pszAlgId: utf16Ptr(tpmSHA256Algorithm),
	}
	buf := make([]byte, len(ct))
	defer clear(buf)
	var cbResult uint32
	st, _, _ = procNCryptDecrypt.Call(
		hKey,
		uintptr(unsafe.Pointer(&ct[0])), uintptr(len(ct)),
		uintptr(unsafe.Pointer(&pad)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&cbResult)),
		ncryptPadOAEPFlag,
	)
	if st != 0 || cbResult != ProfileIDSize+SecretSize {
		return nil, ErrAuthRecoveryInvalid
	}
	if !bytes.Equal(buf[:ProfileIDSize], expectedProfileID[:]) {
		return nil, ErrProfileMismatch
	}
	out := append([]byte(nil), buf[ProfileIDSize:ProfileIDSize+SecretSize]...)
	return out, nil
}

// DeleteTPMKey permanently removes the persisted hardware TPM 2.0 key (revocation).
func DeleteTPMKey(keyName string) error {
	if strings.TrimSpace(keyName) == "" {
		return nil
	}
	var hProv uintptr
	st, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(utf16Ptr(tpmProviderName))), 0)
	if st != 0 {
		return ErrDeviceUnavailable
	}
	defer procNCryptFreeObject.Call(hProv)

	var hKey uintptr
	st, _, _ = procNCryptOpenKey.Call(
		hProv,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(utf16Ptr(keyName))),
		0, 0,
	)
	if st != 0 {
		code := uint32(st)
		if code == ntStatusKeyNotFound || code == ntStatusNotFound {
			return nil
		}
		return fmt.Errorf("tpm open key for delete failed: 0x%08x", code)
	}
	st, _, _ = procNCryptDeleteKey.Call(hKey, 0)
	if st != 0 {
		procNCryptFreeObject.Call(hKey)
		return fmt.Errorf("tpm delete key failed: 0x%08x", uint32(st))
	}
	return nil
}
