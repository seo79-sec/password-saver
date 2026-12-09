// Package cryptov2 implements an isolated version-2 authenticated container.
// It is intentionally not wired into the version-1 vault or application flows.
package cryptov2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	FormatID                  = "passwordsaver-v2"
	FormatVersion             = 2
	RecoveryFormatVersion     = 3
	AuthRecoveryFormatVersion = 4
	AEADAES256GCM             = "aes-256-gcm"
	KDFArgon2id           = "argon2id"

	SaltSize             = 32
	DEKSize              = 32
	MaxPlaintextSize     = 32 << 20
	MaxContainerSize     = 44 << 20
	MinArgonMemoryKiB    = 19 * 1024
	MaxArgonMemoryKiB    = 256 * 1024
	MinArgonTime         = 2
	MaxArgonTime         = 6
	MinArgonThreads      = 1
	MaxArgonThreads      = 8
	Argon2idVersion      = argon2.Version
	defaultArgonTime     = 3
	defaultArgonMemory   = 64 * 1024
	defaultArgonThreads  = 4
	maxAlgorithmIDLength = 64
)

var (
	ErrInvalidContainer     = errors.New("invalid v2 container")
	ErrUnsupportedFormat    = errors.New("unsupported v2 container format or version")
	ErrUnsupportedAlgorithm = errors.New("unsupported v2 cryptographic algorithm")
	ErrAuthentication       = errors.New("v2 authentication failed")
	ErrInvalidParameters    = errors.New("invalid v2 cryptographic parameters")
	ErrInputTooLarge        = errors.New("v2 input exceeds size limit")
	ErrPasswordTooShort     = errors.New("master password must contain at least 12 characters")
)

func validNewPasswordLength(password string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 12
}

// AEADAlgorithm describes a registered authenticated-encryption algorithm.
// Implementations must return a fresh cipher.AEAD from New for each operation.
type AEADAlgorithm interface {
	ID() string
	KeySize() int
	NonceSize() int
	TagSize() int
	GenerateNonce(random io.Reader) ([]byte, error)
	ValidateNonce(nonce []byte) error
	New(key []byte) (cipher.AEAD, error)
}

// AES256GCM is the only algorithm implemented by this stage.
type AES256GCM struct{}

func (AES256GCM) ID() string     { return AEADAES256GCM }
func (AES256GCM) KeySize() int   { return DEKSize }
func (AES256GCM) NonceSize() int { return 12 }
func (AES256GCM) TagSize() int   { return 16 }
func (a AES256GCM) GenerateNonce(random io.Reader) ([]byte, error) {
	nonce := make([]byte, a.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	return nonce, a.ValidateNonce(nonce)
}
func (a AES256GCM) ValidateNonce(nonce []byte) error {
	if len(nonce) != a.NonceSize() {
		return fmt.Errorf("%w: AES-256-GCM nonce must be 12 bytes", ErrInvalidParameters)
	}
	return nil
}
func (AES256GCM) New(key []byte) (cipher.AEAD, error) {
	if len(key) != DEKSize {
		return nil, fmt.Errorf("%w: AES-256-GCM requires a 32-byte key", ErrInvalidParameters)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// RFC9058MGMNoncePolicy implements MGM's nonce shape rules for a provider that
// implements the mode: exactly one block, with the most significant bit clear
// because the ICN value occupies only n-1 bits.
// It does not implement MGM or provide a complete MGM algorithm provider.
type RFC9058MGMNoncePolicy struct {
	BlockSize int
}

func (p RFC9058MGMNoncePolicy) GenerateNonce(random io.Reader) ([]byte, error) {
	if p.BlockSize <= 0 {
		return nil, ErrInvalidParameters
	}
	nonce := make([]byte, p.BlockSize)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	nonce[0] &= 0x7f
	return nonce, p.ValidateNonce(nonce)
}

func (p RFC9058MGMNoncePolicy) ValidateNonce(nonce []byte) error {
	if p.BlockSize <= 0 || len(nonce) != p.BlockSize || nonce[0]&0x80 != 0 {
		return fmt.Errorf("%w: invalid RFC 9058 MGM nonce", ErrInvalidParameters)
	}
	return nil
}

// KDFConfig selects resource-bounded Argon2id parameters for new containers.
type KDFConfig struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// KDFMetadata is serialized in the container and authenticated as AAD.
type KDFMetadata struct {
	ID        string `json:"id"`
	Version   uint32 `json:"version"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Salt      string `json:"salt"`
}

// Container is the canonical JSON wire representation. AEAD tags are appended
// to WrappedDEK and Ciphertext by cipher.AEAD.Seal and stored in those fields.
type Container struct {
	Format     string        `json:"format"`
	Version    uint16        `json:"version"`
	AEAD       string        `json:"aead"`
	KDF        KDFMetadata   `json:"kdf"`
	WrapNonce  string        `json:"wrapNonce"`
	WrappedDEK string        `json:"wrappedDEK"`
	Nonce        string            `json:"nonce"`
	Ciphertext   string            `json:"ciphertext"`
	Recovery     *RecoverySlot     `json:"recovery,omitempty"`
	AuthRecovery *AuthRecoverySlot `json:"authRecovery,omitempty"`
}

// Options configures an Engine. Random is injectable for deterministic failure
// tests; production callers should leave it nil to use crypto/rand.Reader.
type Options struct {
	Random      io.Reader
	KDF         KDFConfig
	AlgorithmID string
}

// Engine implements an authenticated, versioned envelope-encryption format.
// Each Encrypt call creates a fresh DEK and fresh KDF salt. The DEK is used for
// one payload Seal, and the derived KEK is used for one DEK-wrapping Seal.
type Engine struct {
	random      io.Reader
	randomMu    sync.Mutex
	kdf         KDFConfig
	algorithmID string
	algorithms  map[string]AEADAlgorithm
}

// NewEngine creates an AES-256-GCM engine and optionally registers additional
// AEAD implementations for future formats. AES-256-GCM remains registered for
// reading existing v2 containers. An unregistered ID is never accepted.
func NewEngine(options Options, additional ...AEADAlgorithm) (*Engine, error) {
	if options.KDF == (KDFConfig{}) {
		options.KDF = KDFConfig{Time: defaultArgonTime, MemoryKiB: defaultArgonMemory, Threads: defaultArgonThreads}
	}
	if err := validateKDFConfig(options.KDF); err != nil {
		return nil, err
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}
	algorithms := map[string]AEADAlgorithm{AEADAES256GCM: AES256GCM{}}
	for _, algorithm := range additional {
		if algorithm == nil || !validAlgorithmID(algorithm.ID()) || algorithm.KeySize() != DEKSize || algorithm.NonceSize() <= 0 || algorithm.TagSize() <= 0 {
			return nil, fmt.Errorf("%w: invalid AEAD registration", ErrInvalidParameters)
		}
		if _, exists := algorithms[algorithm.ID()]; exists {
			return nil, fmt.Errorf("%w: duplicate AEAD ID %q", ErrInvalidParameters, algorithm.ID())
		}
		algorithms[algorithm.ID()] = algorithm
	}
	selected := options.AlgorithmID
	if selected == "" {
		selected = AEADAES256GCM
	}
	if _, ok := algorithms[selected]; !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, selected)
	}
	return &Engine{random: options.Random, kdf: options.KDF, algorithmID: selected, algorithms: algorithms}, nil
}

// Encrypt serializes plaintext into a v2 envelope. It never modifies v1 files.
func (e *Engine) Encrypt(masterPassword string, plaintext []byte) ([]byte, error) {
	return e.encrypt(masterPassword, plaintext, nil)
}

func (e *Engine) encrypt(masterPassword string, plaintext, recoveryKey []byte) ([]byte, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	if len(plaintext) > MaxPlaintextSize {
		return nil, ErrInputTooLarge
	}
	if !validNewPasswordLength(masterPassword) {
		return nil, ErrPasswordTooShort
	}
	algorithm := e.algorithms[e.algorithmID]
	if algorithm == nil {
		return nil, ErrUnsupportedAlgorithm
	}
	if algorithm.KeySize() != DEKSize || algorithm.NonceSize() <= 0 || algorithm.TagSize() <= 0 {
		return nil, ErrInvalidParameters
	}

	salt := make([]byte, SaltSize)
	dek := make([]byte, DEKSize)
	for _, value := range [][]byte{salt, dek} {
		if err := e.randomBytes(value); err != nil {
			wipe(dek)
			return nil, fmt.Errorf("secure random generation failed: %w", err)
		}
	}
	wrapNonce, err := e.generateNonce(algorithm)
	if err != nil {
		wipe(dek)
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	nonce, err := e.generateNonce(algorithm)
	if err != nil {
		wipe(dek)
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	defer wipe(dek)

	passwordBytes := []byte(masterPassword)
	defer wipe(passwordBytes)
	kek := deriveKEK(passwordBytes, salt, e.kdf)
	defer wipe(kek)

	metadata := Container{
		Format:  FormatID,
		Version: FormatVersion,
		AEAD:    algorithm.ID(),
		KDF: KDFMetadata{
			ID: KDFArgon2id, Version: Argon2idVersion,
			Time: e.kdf.Time, MemoryKiB: e.kdf.MemoryKiB, Threads: e.kdf.Threads,
			Salt: base64.StdEncoding.EncodeToString(salt),
		},
	}
	if recoveryKey != nil {
		metadata.Version = RecoveryFormatVersion
	}
	wrapAAD := makeWrapAAD(metadata, salt, wrapNonce)
	wrappedDEK, err := sealAEAD(algorithm, kek, wrapNonce, dek, wrapAAD)
	if err != nil {
		return nil, err
	}
	metadata.WrapNonce = base64.StdEncoding.EncodeToString(wrapNonce)
	metadata.WrappedDEK = base64.StdEncoding.EncodeToString(wrappedDEK)
	metadata.Nonce = base64.StdEncoding.EncodeToString(nonce)
	if recoveryKey != nil {
		slot, err := e.wrapRecoveryKey(metadata, algorithm, dek, recoveryKey)
		if err != nil {
			return nil, err
		}
		metadata.Recovery = slot
	}
	payloadAAD := makePayloadAAD(metadata, nonce)
	ciphertext, err := sealAEAD(algorithm, dek, nonce, plaintext, payloadAAD)
	if err != nil {
		return nil, err
	}
	metadata.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)
	serialized, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	if len(serialized) > MaxContainerSize {
		return nil, ErrInputTooLarge
	}
	return serialized, nil
}

// Decrypt parses, validates, authenticates, and opens a v2 container. Structural
// and KDF resource limits are checked before any Argon2id work is performed.
func (e *Engine) Decrypt(masterPassword string, serialized []byte) ([]byte, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	if len(serialized) > MaxContainerSize {
		return nil, ErrInputTooLarge
	}
	// Legacy containers created before rune-count enforcement may use 6-11
	// multi-byte UTF-8 characters (>=12 bytes); keep opening them readable.
	if len(masterPassword) < 12 {
		return nil, ErrPasswordTooShort
	}
	opened, err := e.openContainer(masterPassword, serialized)
	if err != nil {
		return nil, err
	}
	wipe(opened.dek)
	return opened.plaintext, nil
}

func upgradedKDFConfig(current, target KDFConfig) KDFConfig {
	return KDFConfig{
		Time:      max(current.Time, target.Time),
		MemoryKiB: max(current.MemoryKiB, target.MemoryKiB),
		Threads:   max(current.Threads, target.Threads),
	}
}

// ChangeMasterPassword authenticates the complete current container, then
// rewraps its existing DEK with a new Argon2id salt, non-downgrading KDF
// parameters (at least e.kdf), and KEK. Payload ciphertext, nonce, and any
// recovery slot are preserved byte-for-byte. It does not write files.
func (e *Engine) ChangeMasterPassword(serialized []byte, currentPassword, newPassword string) ([]byte, error) {
	if e == nil {
		return nil, ErrInvalidParameters
	}
	if !validNewPasswordLength(newPassword) {
		return nil, ErrPasswordTooShort
	}
	opened, err := e.openContainer(currentPassword, serialized)
	if err != nil {
		return nil, err
	}
	defer wipe(opened.dek)
	wipe(opened.plaintext)

	algorithm := e.algorithms[opened.container.AEAD]
	if algorithm == nil {
		return nil, ErrUnsupportedAlgorithm
	}
	salt := make([]byte, SaltSize)
	if err := e.randomBytes(salt); err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	wrapNonce, err := e.generateNonce(algorithm)
	if err != nil {
		return nil, fmt.Errorf("secure random generation failed: %w", err)
	}
	passwordBytes := []byte(newPassword)
	defer wipe(passwordBytes)
	kdfConfig := upgradedKDFConfig(
		KDFConfig{Time: opened.container.KDF.Time, MemoryKiB: opened.container.KDF.MemoryKiB, Threads: opened.container.KDF.Threads},
		e.kdf,
	)
	if err := validateKDFConfig(kdfConfig); err != nil {
		return nil, err
	}
	kek := deriveKEK(passwordBytes, salt, kdfConfig)
	defer wipe(kek)

	rotated := opened.container
	rotated.KDF = KDFMetadata{
		ID:        KDFArgon2id,
		Version:   Argon2idVersion,
		Time:      kdfConfig.Time,
		MemoryKiB: kdfConfig.MemoryKiB,
		Threads:   kdfConfig.Threads,
		Salt:      base64.StdEncoding.EncodeToString(salt),
	}
	rotated.WrapNonce = base64.StdEncoding.EncodeToString(wrapNonce)
	wrapAAD := makeWrapAAD(rotated, salt, wrapNonce)
	wrappedDEK, err := sealAEAD(algorithm, kek, wrapNonce, opened.dek, wrapAAD)
	if err != nil {
		return nil, err
	}
	rotated.WrappedDEK = base64.StdEncoding.EncodeToString(wrappedDEK)
	result, err := json.Marshal(rotated)
	if err != nil {
		return nil, err
	}
	if len(result) > MaxContainerSize {
		return nil, ErrInputTooLarge
	}
	return result, nil
}

type openedContainer struct {
	container Container
	nonce     []byte
	dek       []byte
	plaintext []byte
}

func (e *Engine) openContainer(masterPassword string, serialized []byte) (openedContainer, error) {
	var opened openedContainer
	if len(serialized) > MaxContainerSize {
		return opened, ErrInputTooLarge
	}
	if len(masterPassword) < 12 {
		return opened, ErrPasswordTooShort
	}
	validated, err := e.validateContainer(serialized)
	if err != nil {
		return opened, err
	}
	passwordBytes := []byte(masterPassword)
	defer wipe(passwordBytes)
	kek := deriveKEK(passwordBytes, validated.salt, validated.kdf)
	defer wipe(kek)
	dek, err := openAEAD(validated.algorithm, kek, validated.wrapNonce, validated.wrappedDEK,
		makeWrapAAD(validated.container, validated.salt, validated.wrapNonce))
	if err != nil || len(dek) != DEKSize {
		wipe(dek)
		return opened, ErrAuthentication
	}
	plaintext, err := validated.openPayload(dek)
	if err != nil {
		wipe(dek)
		return opened, err
	}
	return openedContainer{container: validated.container, nonce: validated.nonce, dek: dek, plaintext: plaintext}, nil
}

type validatedContainer struct {
	container                                      Container
	algorithm                                      AEADAlgorithm
	kdf                                            KDFConfig
	salt, wrapNonce, wrappedDEK, nonce, ciphertext []byte
}

// ValidateContainer checks the wire format and resource limits without a secret.
func (e *Engine) ValidateContainer(serialized []byte) error {
	_, err := e.validateContainer(serialized)
	return err
}

func (e *Engine) validateContainer(serialized []byte) (validatedContainer, error) {
	if e == nil {
		return validatedContainer{}, ErrInvalidParameters
	}
	container, err := parseContainer(serialized)
	if err != nil {
		return validatedContainer{}, err
	}
	if container.Format != FormatID || !validContainerVersionSlots(container) {
		return validatedContainer{}, ErrUnsupportedFormat
	}
	if container.KDF.ID != KDFArgon2id || container.KDF.Version != Argon2idVersion {
		return validatedContainer{}, ErrUnsupportedFormat
	}
	kdfConfig := KDFConfig{Time: container.KDF.Time, MemoryKiB: container.KDF.MemoryKiB, Threads: container.KDF.Threads}
	if err := validateKDFConfig(kdfConfig); err != nil {
		return validatedContainer{}, err
	}
	algorithm := e.algorithms[container.AEAD]
	if algorithm == nil {
		return validatedContainer{}, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, container.AEAD)
	}
	if algorithm.KeySize() != DEKSize || algorithm.NonceSize() <= 0 || algorithm.TagSize() <= 0 {
		return validatedContainer{}, ErrInvalidParameters
	}
	salt, err := decodeCanonicalBase64(container.KDF.Salt, SaltSize)
	if err != nil || len(salt) != SaltSize {
		return validatedContainer{}, ErrInvalidContainer
	}
	wrapNonce, err := decodeCanonicalBase64(container.WrapNonce, algorithm.NonceSize())
	if err != nil || algorithm.ValidateNonce(wrapNonce) != nil {
		return validatedContainer{}, ErrInvalidContainer
	}
	nonce, err := decodeCanonicalBase64(container.Nonce, algorithm.NonceSize())
	if err != nil || algorithm.ValidateNonce(nonce) != nil {
		return validatedContainer{}, ErrInvalidContainer
	}
	wrappedDEK, err := decodeCanonicalBase64(container.WrappedDEK, DEKSize+algorithm.TagSize())
	if err != nil || len(wrappedDEK) != DEKSize+algorithm.TagSize() {
		return validatedContainer{}, ErrInvalidContainer
	}
	maxCiphertext := MaxPlaintextSize + algorithm.TagSize()
	ciphertext, err := decodeCanonicalBase64(container.Ciphertext, maxCiphertext)
	if err != nil || len(ciphertext) < algorithm.TagSize() || len(ciphertext) > maxCiphertext {
		return validatedContainer{}, ErrInvalidContainer
	}

	if _, _, _, err := recoverySlotFields(container.Recovery, algorithm); err != nil {
		return validatedContainer{}, err
	}
	if _, _, _, _, err := authRecoverySlotFields(container.AuthRecovery, algorithm); err != nil {
		return validatedContainer{}, err
	}
	return validatedContainer{container, algorithm, kdfConfig, salt, wrapNonce, wrappedDEK, nonce, ciphertext}, nil
}

func validContainerVersionSlots(container Container) bool {
	switch container.Version {
	case FormatVersion:
		return container.Recovery == nil && container.AuthRecovery == nil
	case RecoveryFormatVersion:
		return container.Recovery != nil && container.AuthRecovery == nil
	case AuthRecoveryFormatVersion:
		return container.AuthRecovery != nil
	default:
		return false
	}
}

func (v validatedContainer) openPayload(dek []byte) ([]byte, error) {
	plaintext, err := openAEAD(v.algorithm, dek, v.nonce, v.ciphertext, makePayloadAAD(v.container, v.nonce))
	if err != nil {
		wipe(plaintext)
		return nil, ErrAuthentication
	}
	if len(plaintext) > MaxPlaintextSize {
		wipe(plaintext)
		return nil, ErrInputTooLarge
	}
	return plaintext, nil
}

var ciphertextJSONFieldPrefix = []byte(`,"ciphertext":"`)

func parseContainer(serialized []byte) (Container, error) {
	var container Container
	if len(serialized) == 0 || len(serialized) > MaxContainerSize {
		return container, ErrInputTooLarge
	}
	if err := json.Unmarshal(serialized, &container); err != nil {
		return Container{}, fmt.Errorf("%w: %v", ErrInvalidContainer, err)
	}
	if !matchesCanonicalContainerJSON(container, serialized) {
		return Container{}, ErrInvalidContainer
	}
	if !validAlgorithmID(container.AEAD) || !validAlgorithmID(container.KDF.ID) {
		return Container{}, ErrInvalidContainer
	}
	return container, nil
}

// matchesCanonicalContainerJSON verifies serialized equals json.Marshal(container)
// without re-allocating and re-marshaling the large Ciphertext string on the
// common ASCII base64 path.
func matchesCanonicalContainerJSON(container Container, serialized []byte) bool {
	if isUnescapedJSONASCII(container.Ciphertext) {
		skeleton := container
		skeleton.Ciphertext = ""
		skelJSON, err := json.Marshal(skeleton)
		if err != nil {
			return false
		}
		idx := bytes.Index(skelJSON, ciphertextJSONFieldPrefix)
		if idx >= 0 {
			prefixEnd := idx + len(ciphertextJSONFieldPrefix)
			prefix := skelJSON[:prefixEnd]
			suffix := skelJSON[prefixEnd:]
			ctLen := len(container.Ciphertext)
			if len(serialized) != len(prefix)+ctLen+len(suffix) {
				return false
			}
			if !bytes.HasPrefix(serialized, prefix) || !bytes.HasSuffix(serialized, suffix) {
				return false
			}
			return string(serialized[len(prefix):len(prefix)+ctLen]) == container.Ciphertext
		}
	}
	canonical, err := json.Marshal(container)
	return err == nil && bytes.Equal(canonical, serialized)
}

func isUnescapedJSONASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x20 || b >= 0x7f || b == '"' || b == '\\' || b == '<' || b == '>' || b == '&' {
			return false
		}
	}
	return true
}

func validateKDFConfig(config KDFConfig) error {
	if config.Time < MinArgonTime || config.Time > MaxArgonTime ||
		config.MemoryKiB < MinArgonMemoryKiB || config.MemoryKiB > MaxArgonMemoryKiB ||
		config.Threads < MinArgonThreads || config.Threads > MaxArgonThreads {
		return fmt.Errorf("%w: Argon2id values outside accepted bounds", ErrInvalidParameters)
	}
	return nil
}

func deriveKEK(password, salt []byte, config KDFConfig) []byte {
	return argon2.IDKey(password, salt, config.Time, config.MemoryKiB, config.Threads, DEKSize)
}

func (e *Engine) randomBytes(destination []byte) error {
	_, err := io.ReadFull(engineRandomReader{engine: e}, destination)
	return err
}

func (e *Engine) generateNonce(algorithm AEADAlgorithm) ([]byte, error) {
	nonce, err := algorithm.GenerateNonce(engineRandomReader{engine: e})
	if err != nil {
		return nil, err
	}
	if len(nonce) != algorithm.NonceSize() || algorithm.ValidateNonce(nonce) != nil {
		return nil, ErrInvalidParameters
	}
	return nonce, nil
}

type engineRandomReader struct{ engine *Engine }

func (r engineRandomReader) Read(buffer []byte) (int, error) {
	r.engine.randomMu.Lock()
	defer r.engine.randomMu.Unlock()
	return r.engine.random.Read(buffer)
}

func sealAEAD(algorithm AEADAlgorithm, key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(key) != algorithm.KeySize() || len(nonce) != algorithm.NonceSize() {
		return nil, ErrInvalidParameters
	}
	aead, err := algorithm.New(key)
	if err != nil {
		return nil, err
	}
	if aead == nil || aead.NonceSize() != algorithm.NonceSize() || aead.Overhead() != algorithm.TagSize() {
		return nil, ErrInvalidParameters
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func openAEAD(algorithm AEADAlgorithm, key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != algorithm.KeySize() || len(nonce) != algorithm.NonceSize() || len(ciphertext) < algorithm.TagSize() {
		return nil, ErrInvalidParameters
	}
	aead, err := algorithm.New(key)
	if err != nil {
		return nil, err
	}
	if aead == nil || aead.NonceSize() != algorithm.NonceSize() || aead.Overhead() != algorithm.TagSize() {
		return nil, ErrInvalidParameters
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

func makeWrapAAD(container Container, salt, wrapNonce []byte) []byte {
	var buffer bytes.Buffer
	buffer.WriteString("PasswordSaver/v2/DEK-WRAP\x00")
	writeField(&buffer, []byte(container.Format))
	_ = binary.Write(&buffer, binary.BigEndian, container.Version)
	writeField(&buffer, []byte(container.AEAD))
	writeField(&buffer, []byte(container.KDF.ID))
	_ = binary.Write(&buffer, binary.BigEndian, container.KDF.Version)
	_ = binary.Write(&buffer, binary.BigEndian, container.KDF.Time)
	_ = binary.Write(&buffer, binary.BigEndian, container.KDF.MemoryKiB)
	buffer.WriteByte(container.KDF.Threads)
	writeField(&buffer, salt)
	writeField(&buffer, wrapNonce)
	return buffer.Bytes()
}

func makePayloadAAD(container Container, nonce []byte) []byte {
	var buffer bytes.Buffer
	buffer.WriteString("PasswordSaver/v2/PAYLOAD\x00")
	writeField(&buffer, []byte(container.Format))
	_ = binary.Write(&buffer, binary.BigEndian, container.Version)
	writeField(&buffer, []byte(container.AEAD))
	writeField(&buffer, nonce)
	if slot := container.Recovery; slot != nil {
		buffer.WriteString("PasswordSaver/v2/RECOVERY-SLOT\x00")
		_ = binary.Write(&buffer, binary.BigEndian, slot.Version)
		writeField(&buffer, []byte(slot.Salt))
		writeField(&buffer, []byte(slot.Nonce))
		writeField(&buffer, []byte(slot.WrappedDEK))
	}
	if slot := container.AuthRecovery; slot != nil {
		buffer.WriteString("PasswordSaver/v2/AUTH-RECOVERY-SLOT\x00")
		_ = binary.Write(&buffer, binary.BigEndian, slot.Version)
		writeField(&buffer, []byte(slot.Method))
		writeField(&buffer, []byte(slot.ProfileID))
		writeField(&buffer, []byte(slot.AuthenticatorID))
		writeField(&buffer, []byte(slot.CredentialID))
		writeField(&buffer, []byte(slot.Label))
		writeField(&buffer, []byte(slot.PRFSalt))
		writeField(&buffer, []byte(slot.Salt))
		writeField(&buffer, []byte(slot.Nonce))
		writeField(&buffer, []byte(slot.WrappedDEK))
	}
	return buffer.Bytes()
}

func writeField(buffer *bytes.Buffer, value []byte) {
	_ = binary.Write(buffer, binary.BigEndian, uint32(len(value)))
	_, _ = buffer.Write(value)
}

func decodeCanonicalBase64(encoded string, maximumDecoded int) ([]byte, error) {
	maximumEncoded := base64.StdEncoding.EncodedLen(maximumDecoded)
	if len(encoded) > maximumEncoded {
		return nil, ErrInputTooLarge
	}
	// encoding/base64.Strict still skips \r and \n; reject them up front so a
	// strict decode with matching EncodedLen is a bijection with EncodeToString.
	if strings.IndexByte(encoded, '\n') >= 0 || strings.IndexByte(encoded, '\r') >= 0 {
		return nil, ErrInvalidContainer
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) > maximumDecoded || base64.StdEncoding.EncodedLen(len(decoded)) != len(encoded) {
		return nil, ErrInvalidContainer
	}
	return decoded, nil
}

func validAlgorithmID(value string) bool {
	if len(value) == 0 || len(value) > maxAlgorithmIDLength {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' && character != '.' {
			return false
		}
	}
	return true
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
