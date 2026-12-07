//go:build windows

package authrecovery

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	webauthnDLL             = syscall.NewLazyDLL("webauthn.dll")
	user32DLL               = syscall.NewLazyDLL("user32.dll")
	procWebAuthNApiVersion  = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	procWebAuthNIsUVPA      = webauthnDLL.NewProc("WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable")
	procWebAuthNGetAuthList = webauthnDLL.NewProc("WebAuthNGetAuthenticatorList")
	procWebAuthNFreeAuthLst = webauthnDLL.NewProc("WebAuthNFreeAuthenticatorList")
	procWebAuthNMakeCred    = webauthnDLL.NewProc("WebAuthNAuthenticatorMakeCredential")
	procWebAuthNGetAssert   = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procWebAuthNFreeAttest  = webauthnDLL.NewProc("WebAuthNFreeCredentialAttestation")
	procWebAuthNFreeAssert  = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	procGetForegroundWindow = user32DLL.NewProc("GetForegroundWindow")
)

const (
	webauthnAttachmentAny           = 0
	webauthnAttachmentPlatform      = 1
	webauthnAttachmentCrossPlatform = 2

	webauthnUVRequired  = 1
	webauthnAttestNone  = 1
	webauthnCoseES256   = -7
	webauthnCoseRS256   = -257
	webauthnTimeoutMS   = 60000
	webauthnHMACRawFlag = 0x00100000

	hrUserCancelled     uint32 = 0x80090036 // NTE_USER_CANCELLED
	hrWin32Cancelled    uint32 = 0x800704C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)
	hrNotSupported      uint32 = 0x80090029 // NTE_NOT_SUPPORTED
	hrWin32NotSupported uint32 = 0x80070032 // HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)
	hrDeviceNotFound    uint32 = 0x80090035 // NTE_DEVICE_NOT_FOUND
	hrNotFound          uint32 = 0x80090011 // NTE_NOT_FOUND
	hrTimeout           uint32 = 0x800705B4 // HRESULT_FROM_WIN32(ERROR_TIMEOUT)
)

// Exact Win32 structs matching Windows SDK 10.0.26100.0\um\webauthn.h (x64 ABI).

type winAuthDetailsOptions struct {
	dwVersion uint32
}

type winAuthDetails struct {
	dwVersion             uint32
	cbAuthenticatorId     uint32
	pbAuthenticatorId     *byte
	pwszAuthenticatorName *uint16
	cbAuthenticatorLogo   uint32
	pbAuthenticatorLogo   *byte
	bLocked               int32
}

type winAuthDetailsList struct {
	cAuthenticatorDetails  uint32
	ppAuthenticatorDetails **winAuthDetails
}

type winRPEntityInfo struct {
	dwVersion uint32
	pwszId    *uint16
	pwszName  *uint16
	pwszIcon  *uint16
}

type winUserEntityInfo struct {
	dwVersion       uint32
	cbId            uint32
	pbId            *byte
	pwszName        *uint16
	pwszIcon        *uint16
	pwszDisplayName *uint16
}

type winClientData struct {
	dwVersion        uint32
	cbClientDataJSON uint32
	pbClientDataJSON *byte
	pwszHashAlgId    *uint16
}

type winCoseCredParam struct {
	dwVersion          uint32
	pwszCredentialType *uint16
	lAlg               int32
}

type winCoseCredParams struct {
	cCredentialParameters uint32
	pCredentialParameters *winCoseCredParam
}

type winCredential struct {
	dwVersion          uint32
	cbId               uint32
	pbId               *byte
	pwszCredentialType *uint16
}

type winCredentials struct {
	cCredentials uint32
	pCredentials *winCredential
}

type winCredentialEx struct {
	dwVersion          uint32
	cbId               uint32
	pbId               *byte
	pwszCredentialType *uint16
	dwTransports       uint32
}

type winCredentialList struct {
	cCredentials  uint32
	ppCredentials **winCredentialEx
}

type winExtension struct {
	pwszExtensionIdentifier *uint16
	cbExtension             uint32
	pvExtension             unsafe.Pointer
}

type winExtensions struct {
	cExtensions uint32
	pExtensions *winExtension
}

type winHMACSecretSalt struct {
	cbFirst  uint32
	pbFirst  *byte
	cbSecond uint32
	pbSecond *byte
}

type winCredWithHMACSecretSalt struct {
	cbCredID        uint32
	pbCredID        *byte
	pHmacSecretSalt *winHMACSecretSalt
}

type winHMACSecretSaltValues struct {
	pGlobalHmacSalt             *winHMACSecretSalt
	cCredWithHmacSecretSaltList uint32
	pCredWithHmacSecretSaltList *winCredWithHMACSecretSalt
}

// WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS (through VERSION_8)
type winMakeCredentialOptionsV8 struct {
	dwVersion                         uint32
	dwTimeoutMilliseconds             uint32
	CredentialList                    winCredentials
	Extensions                        winExtensions
	dwAuthenticatorAttachment         uint32
	bRequireResidentKey               int32
	dwUserVerificationRequirement     uint32
	dwAttestationConveyancePreference uint32
	dwFlags                           uint32
	pCancellationId                   unsafe.Pointer
	pExcludeCredentialList            *winCredentialList
	dwEnterpriseAttestation           uint32
	dwLargeBlobSupport                uint32
	bPreferResidentKey                int32
	bBrowserInPrivateMode             int32
	bEnablePrf                        int32
	pLinkedDevice                     unsafe.Pointer
	cbJsonExt                         uint32
	pbJsonExt                         *byte
	pPRFGlobalEval                    *winHMACSecretSalt
	cCredentialHints                  uint32
	ppwszCredentialHints              **uint16
	bThirdPartyPayment                int32
}

// WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS (through VERSION_6)
type winGetAssertionOptionsV6 struct {
	dwVersion                     uint32
	dwTimeoutMilliseconds         uint32
	CredentialList                winCredentials
	Extensions                    winExtensions
	dwAuthenticatorAttachment     uint32
	dwUserVerificationRequirement uint32
	dwFlags                       uint32
	pwszU2fAppId                  *uint16
	pbU2fAppId                    *int32
	pCancellationId               unsafe.Pointer
	pAllowCredentialList          *winCredentialList
	dwCredLargeBlobOperation      uint32
	cbCredLargeBlob               uint32
	pbCredLargeBlob               *byte
	pHmacSecretSaltValues         *winHMACSecretSaltValues
	bBrowserInPrivateMode         int32
}

// WEBAUTHN_CREDENTIAL_ATTESTATION (through VERSION_7)
type winCredentialAttestation struct {
	dwVersion                  uint32
	pwszFormatType             *uint16
	cbAuthenticatorData        uint32
	pbAuthenticatorData        *byte
	cbAttestation              uint32
	pbAttestation              *byte
	dwAttestationDecodeType    uint32
	pvAttestationDecode        unsafe.Pointer
	cbAttestationObject        uint32
	pbAttestationObject        *byte
	cbCredentialId             uint32
	pbCredentialId             *byte
	Extensions                 winExtensions
	dwUsedTransport            uint32
	bEpAtt                     int32
	bLargeBlobSupported        int32
	bResidentKey               int32
	bPrfEnabled                int32
	cbUnsignedExtensionOutputs uint32
	pbUnsignedExtensionOutputs *byte
	pHmacSecret                *winHMACSecretSalt
}

// WEBAUTHN_ASSERTION (through VERSION_4)
type winAssertion struct {
	dwVersion             uint32
	cbAuthenticatorData   uint32
	pbAuthenticatorData   *byte
	cbSignature           uint32
	pbSignature           *byte
	Credential            winCredential
	cbUserId              uint32
	pbUserId              *byte
	Extensions            winExtensions
	cbCredLargeBlob       uint32
	pbCredLargeBlob       *byte
	dwCredLargeBlobStatus uint32
	pHmacSecret           *winHMACSecretSalt
	dwUsedTransport       uint32
}

// WebAuthnRegistration contains the credential and optional initial PRF output
// returned by a physical Windows WebAuthn PRF registration ceremony.
type WebAuthnRegistration struct {
	DeviceBound   bool
	CredentialID  []byte
	AAGUIDHex     string
	UsedTransport uint32
	PRFEnabled    bool
	PRFOutput     []byte // 32 bytes if evaluated during MakeCredential; caller must clear
}

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

// ProbeWebAuthn performs a read-only, non-interactive query of Windows
// webauthn.dll version, UVPA availability, and registered authenticators.
func ProbeWebAuthn() WebAuthnCapabilities {
	caps := WebAuthnCapabilities{Authenticators: []AuthenticatorInfo{}}
	if err := webauthnDLL.Load(); err != nil {
		return caps
	}
	caps.Available = true
	if procWebAuthNApiVersion.Find() == nil {
		v, _, _ := procWebAuthNApiVersion.Call()
		caps.APIVersion = uint32(v)
		caps.PRFApiReady = caps.APIVersion >= 6
	}
	if procWebAuthNIsUVPA.Find() == nil {
		var uvpa int32
		hr, _, _ := procWebAuthNIsUVPA.Call(uintptr(unsafe.Pointer(&uvpa)))
		caps.UVPAAvailable = hr == 0 && uvpa != 0
	}
	if caps.APIVersion >= 9 && procWebAuthNGetAuthList.Find() == nil && procWebAuthNFreeAuthLst.Find() == nil {
		opts := winAuthDetailsOptions{dwVersion: 1}
		var list *winAuthDetailsList
		hr, _, _ := procWebAuthNGetAuthList.Call(uintptr(unsafe.Pointer(&opts)), uintptr(unsafe.Pointer(&list)))
		if hr == 0 && list != nil {
			defer procWebAuthNFreeAuthLst.Call(uintptr(unsafe.Pointer(list)))
			if list.cAuthenticatorDetails > 0 && list.ppAuthenticatorDetails != nil {
				ptrs := unsafe.Slice(list.ppAuthenticatorDetails, list.cAuthenticatorDetails)
				for _, d := range ptrs {
					if d == nil {
						continue
					}
					name := ""
					if d.pwszAuthenticatorName != nil {
						name = syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(d.pwszAuthenticatorName))[:])
					}
					idHex := ""
					if d.cbAuthenticatorId > 0 && d.pbAuthenticatorId != nil {
						idHex = hex.EncodeToString(unsafe.Slice(d.pbAuthenticatorId, d.cbAuthenticatorId))
					}
					caps.Authenticators = append(caps.Authenticators, AuthenticatorInfo{
						Name:   name,
						IDHex:  idHex,
						Locked: d.bLocked != 0,
					})
				}
			}
		}
	}
	return caps
}

func defaultWindowHandle(hwnd uintptr) uintptr {
	if hwnd != 0 {
		return hwnd
	}
	if procGetForegroundWindow.Find() == nil {
		h, _, _ := procGetForegroundWindow.Call()
		return h
	}
	return 0
}

func mapWebAuthnHRESULT(hr uint32) error {
	switch hr {
	case 0:
		return nil
	case hrUserCancelled, hrWin32Cancelled, hrTimeout:
		return ErrUserCancelled
	case hrNotSupported, hrWin32NotSupported:
		return ErrPRFNotSupported
	case hrDeviceNotFound:
		return ErrDeviceUnavailable
	case hrNotFound:
		return ErrCredentialNotFound
	default:
		return fmt.Errorf("webauthn.dll error 0x%08x", hr)
	}
}

func buildClientDataJSON(typ, rpID string) ([]byte, error) {
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{
		Type:      typ,
		Challenge: base64.RawURLEncoding.EncodeToString(challenge),
		Origin:    "https://" + rpID,
	})
}

// RegisterWebAuthnPRF performs a native Windows WebAuthn registration ceremony
// requesting mandatory User Verification and PRF / hmac-secret support.
func RegisterWebAuthnPRF(hwnd uintptr, rpID, userDisplayName string, userID, prfSalt []byte, attachment uint32) (*WebAuthnRegistration, error) {
	caps := ProbeWebAuthn()
	if !caps.Available || caps.APIVersion < 3 {
		return nil, ErrPlatformUnsupported
	}
	if len(userID) == 0 || len(prfSalt) != SaltSize {
		return nil, ErrInvalidSecret
	}
	clientJSON, err := buildClientDataJSON("webauthn.create", rpID)
	if err != nil {
		return nil, err
	}

	rp := winRPEntityInfo{
		dwVersion: 1,
		pwszId:    utf16Ptr(rpID),
		pwszName:  utf16Ptr("PasswordSaver"),
	}
	user := winUserEntityInfo{
		dwVersion:       1,
		cbId:            uint32(len(userID)),
		pbId:            &userID[0],
		pwszName:        utf16Ptr(userDisplayName),
		pwszDisplayName: utf16Ptr(userDisplayName),
	}
	credType := utf16Ptr("public-key")
	paramsArr := []winCoseCredParam{
		{dwVersion: 1, pwszCredentialType: credType, lAlg: webauthnCoseES256},
		{dwVersion: 1, pwszCredentialType: credType, lAlg: webauthnCoseRS256},
	}
	params := winCoseCredParams{
		cCredentialParameters: uint32(len(paramsArr)),
		pCredentialParameters: &paramsArr[0],
	}
	clientData := winClientData{
		dwVersion:        1,
		cbClientDataJSON: uint32(len(clientJSON)),
		pbClientDataJSON: &clientJSON[0],
		pwszHashAlgId:    utf16Ptr("SHA-256"),
	}

	hmacCreateVal := int32(1)
	ext := winExtension{
		pwszExtensionIdentifier: utf16Ptr("hmac-secret"),
		cbExtension:             uint32(unsafe.Sizeof(hmacCreateVal)),
		pvExtension:             unsafe.Pointer(&hmacCreateVal),
	}
	prfEval := winHMACSecretSalt{
		cbFirst: uint32(len(prfSalt)),
		pbFirst: &prfSalt[0],
	}
	optsVer := uint32(3)
	if caps.APIVersion >= 8 {
		optsVer = 8
	} else if caps.APIVersion >= 6 {
		optsVer = 6
	}
	opts := winMakeCredentialOptionsV8{
		dwVersion:                         optsVer,
		dwTimeoutMilliseconds:             webauthnTimeoutMS,
		Extensions:                        winExtensions{cExtensions: 1, pExtensions: &ext},
		dwAuthenticatorAttachment:         attachment,
		dwUserVerificationRequirement:     webauthnUVRequired,
		dwAttestationConveyancePreference: webauthnAttestNone,
		bEnablePrf:                        1,
	}
	if optsVer >= 8 {
		opts.pPRFGlobalEval = &prfEval
	}

	var attest *winCredentialAttestation
	hr, _, _ := procWebAuthNMakeCred.Call(
		defaultWindowHandle(hwnd),
		uintptr(unsafe.Pointer(&rp)),
		uintptr(unsafe.Pointer(&user)),
		uintptr(unsafe.Pointer(&params)),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&attest)),
	)
	if hr != 0 {
		return nil, mapWebAuthnHRESULT(uint32(hr))
	}
	if attest == nil {
		return nil, ErrAuthRecoveryInvalid
	}
	defer procWebAuthNFreeAttest.Call(uintptr(unsafe.Pointer(attest)))

	prfEnabled := attest.dwVersion >= 5 && attest.bPrfEnabled != 0
	if !prfEnabled && attest.dwVersion >= 2 && attest.Extensions.cExtensions > 0 && attest.Extensions.pExtensions != nil {
		exts := unsafe.Slice(attest.Extensions.pExtensions, attest.Extensions.cExtensions)
		for _, outExt := range exts {
			if outExt.pwszExtensionIdentifier == nil || outExt.pvExtension == nil || outExt.cbExtension < 4 {
				continue
			}
			id := syscall.UTF16ToString((*[256]uint16)(unsafe.Pointer(outExt.pwszExtensionIdentifier))[:])
			if id == "hmac-secret" && *(*int32)(outExt.pvExtension) != 0 {
				prfEnabled = true
			}
		}
	}
	if !prfEnabled {
		return nil, ErrPRFNotSupported
	}
	if attest.cbCredentialId == 0 || attest.pbCredentialId == nil {
		return nil, ErrAuthRecoveryInvalid
	}

	reg := &WebAuthnRegistration{
		CredentialID:  append([]byte(nil), unsafe.Slice(attest.pbCredentialId, attest.cbCredentialId)...),
		PRFEnabled:    true,
		UsedTransport: attest.dwUsedTransport,
	}
	if attest.cbAuthenticatorData >= 55 && attest.pbAuthenticatorData != nil {
		authData := unsafe.Slice(attest.pbAuthenticatorData, attest.cbAuthenticatorData)
		// AuthenticatorData: 32B rpIdHash | 1B flags | 4B signCount | 16B aaguid (if AT flag 0x40 set)
		if authData[32]&0x40 != 0 {
			reg.AAGUIDHex = hex.EncodeToString(authData[37:53])
		}
		reg.DeviceBound = authData[32]&0x1d == 0x05 // UP and UV, no BE or BS.
	}
	if attest.dwVersion >= 7 && attest.pHmacSecret != nil && attest.pHmacSecret.cbFirst == SecretSize && attest.pHmacSecret.pbFirst != nil {
		reg.PRFOutput = append([]byte(nil), unsafe.Slice(attest.pHmacSecret.pbFirst, SecretSize)...)
	}
	return reg, nil
}

// AssertWebAuthnPRF performs a native Windows WebAuthn assertion ceremony
// restricted strictly to credentialID, requiring User Verification, and
// returns the deterministic 32-byte PRF output for prfSalt.
func AssertWebAuthnPRF(hwnd uintptr, rpID string, credentialID, prfSalt []byte) ([]byte, error) {
	return assertWebAuthnPRF(hwnd, rpID, credentialID, prfSalt, false)
}

func AssertWindowsHelloPRF(hwnd uintptr, rpID string, credentialID, prfSalt []byte) ([]byte, error) {
	if hwnd == 0 {
		return nil, ErrPlatformUnsupported
	}
	return assertWebAuthnPRF(hwnd, rpID, credentialID, prfSalt, true)
}

func assertWebAuthnPRF(hwnd uintptr, rpID string, credentialID, prfSalt []byte, localOnly bool) ([]byte, error) {
	caps := ProbeWebAuthn()
	if !caps.Available || caps.APIVersion < 6 {
		return nil, ErrPlatformUnsupported
	}
	if len(credentialID) == 0 || len(prfSalt) != SaltSize {
		return nil, ErrInvalidSecret
	}
	clientJSON, err := buildClientDataJSON("webauthn.get", rpID)
	if err != nil {
		return nil, err
	}
	clientData := winClientData{
		dwVersion:        1,
		cbClientDataJSON: uint32(len(clientJSON)),
		pbClientDataJSON: &clientJSON[0],
		pwszHashAlgId:    utf16Ptr("SHA-256"),
	}
	credEx := winCredentialEx{
		dwVersion:          1,
		cbId:               uint32(len(credentialID)),
		pbId:               &credentialID[0],
		pwszCredentialType: utf16Ptr("public-key"),
	}
	credExPtr := &credEx
	allowList := winCredentialList{
		cCredentials:  1,
		ppCredentials: &credExPtr,
	}
	salt := winHMACSecretSalt{
		cbFirst: uint32(len(prfSalt)),
		pbFirst: &prfSalt[0],
	}
	credSalt := winCredWithHMACSecretSalt{
		cbCredID:        uint32(len(credentialID)),
		pbCredID:        &credentialID[0],
		pHmacSecretSalt: &salt,
	}
	saltValues := winHMACSecretSaltValues{
		pGlobalHmacSalt:             &salt,
		cCredWithHmacSecretSaltList: 1,
		pCredWithHmacSecretSaltList: &credSalt,
	}
	opts := winGetAssertionOptionsV6{
		dwVersion:                     6,
		dwTimeoutMilliseconds:         webauthnTimeoutMS,
		dwAuthenticatorAttachment:     webauthnAttachmentAny,
		dwUserVerificationRequirement: webauthnUVRequired,
		pAllowCredentialList:          &allowList,
		pHmacSecretSaltValues:         &saltValues,
	}

	if localOnly {
		opts.dwAuthenticatorAttachment = webauthnAttachmentPlatform
	}
	var assertion *winAssertion
	hr, _, _ := procWebAuthNGetAssert.Call(
		defaultWindowHandle(hwnd),
		uintptr(unsafe.Pointer(utf16Ptr(rpID))),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&assertion)),
	)
	if hr != 0 {
		return nil, mapWebAuthnHRESULT(uint32(hr))
	}
	if assertion == nil {
		return nil, ErrAuthRecoveryInvalid
	}
	defer procWebAuthNFreeAssert.Call(uintptr(unsafe.Pointer(assertion)))

	if assertion.dwVersion < 3 || assertion.pHmacSecret == nil || assertion.pHmacSecret.cbFirst != SecretSize || assertion.pHmacSecret.pbFirst == nil {
		return nil, ErrPRFNotSupported
	}
	if assertion.cbAuthenticatorData < 37 || assertion.pbAuthenticatorData == nil ||
		assertion.Credential.cbId != uint32(len(credentialID)) || assertion.Credential.pbId == nil {
		return nil, ErrAuthRecoveryInvalid
	}
	authData := unsafe.Slice(assertion.pbAuthenticatorData, 37)
	rpHash := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(authData[:32], rpHash[:]) || authData[32]&0x04 == 0 ||
		!bytes.Equal(unsafe.Slice(assertion.Credential.pbId, len(credentialID)), credentialID) {
		return nil, ErrAuthRecoveryInvalid
	}
	if localOnly && (assertion.dwVersion < 4 || assertion.dwUsedTransport != 0x10 || authData[32]&0x1d != 0x05) {
		return nil, ErrAuthRecoveryInvalid
	}
	out := append([]byte(nil), unsafe.Slice(assertion.pHmacSecret.pbFirst, SecretSize)...)
	return out, nil
}
