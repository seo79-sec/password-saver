package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"password-saver/crypto"
	"path/filepath"
	"slices"
	"sync"
)

func accountsEqual(a, b Account) bool {
	return a.ID == b.ID &&
		a.Title == b.Title &&
		a.Login == b.Login &&
		a.Password == b.Password &&
		a.URL == b.URL &&
		a.Notes == b.Notes &&
		a.Favorite == b.Favorite &&
		a.TOTPSecret == b.TOTPSecret &&
		a.UpdatedAt == b.UpdatedAt &&
		a.SyncVersion == b.SyncVersion &&
		slices.Equal(a.PasswordHistory, b.PasswordHistory)
}

// PasswordHistoryItem stores a previous password revision inside the encrypted vault.
type PasswordHistoryItem struct {
	Password  string `json:"password"`
	ChangedAt int64  `json:"changedAt"`
}

// Account — это структура одной записи (одного сохраненного пароля)
type Account struct {
	ID              string                `json:"id"`
	Title           string                `json:"title"`
	Login           string                `json:"login"`
	Password        string                `json:"password"`
	URL             string                `json:"url,omitempty"`
	Notes           string                `json:"notes,omitempty"`
	Favorite        bool                  `json:"favorite,omitempty"`
	TOTPSecret      string                `json:"totpSecret,omitempty"`
	PasswordHistory []PasswordHistoryItem `json:"passwordHistory,omitempty"`
	UpdatedAt       int64                 `json:"updatedAt"`
	SyncVersion     string                `json:"syncVersion,omitempty"` // UI causal parent; cleared before persistence/export.
}

// TwoFABackupCode stores one single-use 2FA recovery code as a salted SHA-256
// digest inside the encrypted Vault payload. Plaintext codes are never persisted.
type TwoFABackupCode struct {
	Salt string `json:"salt"`
	Hash string `json:"hash"`
	Used bool   `json:"used,omitempty"`
}

// Vault — это наше хранилище, массив аккаунтов
type Vault struct {
	HelloConfirmationDevice string            `json:"helloConfirmationDevice,omitempty"`
	ProfileID               string            `json:"profileID,omitempty"`
	DeviceSetupRole         string            `json:"deviceSetupRole,omitempty"`
	DeviceTransportMode     string            `json:"deviceTransportMode,omitempty"`
	DeviceLocalRelayDir     string            `json:"deviceLocalRelayDir,omitempty"`
	DeviceInvitation        []byte            `json:"deviceInvitation,omitempty"`
	Accounts                []Account         `json:"accounts"`
	TwoFAEnabled            bool              `json:"twoFAEnabled"` // НОВОЕ: Включена ли 2FA
	TwoFASecret             string            `json:"twoFASecret"`  // НОВОЕ: Секретный ключ (будет лежать в зашифрованном виде!)
	TwoFABackupCodes        []TwoFABackupCode `json:"twoFABackupCodes,omitempty"`
}

const dataFile = "vault_data.enc" // Имя файла, где всё будет храниться
const maxVaultFileSize = crypto.CiphertextLimit*4/3 + (1 << 20)

var replaceVaultFile = replaceFile
var syncVaultTempFile = func(f *os.File) error { return f.Sync() }
var syncVaultDirectory = syncDirectory
var errVaultCorrupt = errors.New("файл хранилища поврежден")
var errVaultWrongPassword = errors.New("неверный мастер-пароль")
var errVaultRecoveryAvailable = errors.New("основной файл поврежден или отсутствует; доступна проверенная резервная копия")
var errVaultCommitUncertain = errors.New("запись файла заменена, но синхронизация каталога не подтверждена")
var vaultFileMu sync.Mutex
var recoveryBackupReader = readVaultFile

// Секретный ключ приложения для подписи файла (HMAC)
// Защищает файл от подмены или изменения сторонними программами
var hmacSecret = []byte("PasswordSaver_MTUSI_SecureKey_2026")

// SaveVault шифрует данные и заменяет контейнер атомарно. Перед заменой сохраняется
// предыдущий зашифрованный контейнер в vault_data.enc.bak.
func SaveVault(cm *crypto.CryptoManager, v *Vault) error {
	directory, err := activeVaultStorageDirectory()
	if err != nil {
		return err
	}
	return saveVaultToPath(filepath.Join(directory, dataFile), cm, v)
}

func saveVaultToPath(path string, cm *crypto.CryptoManager, v *Vault) error {
	vaultFileMu.Lock()
	defer vaultFileMu.Unlock()
	// 1. Превращаем структуру Vault в текст (JSON)
	jsonData, err := json.Marshal(v)
	if err != nil {
		return err
	}

	// 2. Шифруем этот JSON
	encryptedData, err := cm.Encrypt(string(jsonData))
	if err != nil {
		return err
	}

	// 3. Превращаем зашифрованные данные снова в JSON
	filePayload, err := json.Marshal(encryptedData)
	if err != nil {
		return err
	}

	// 4. Генерируем HMAC-подпись от зашифрованного payload
	h := hmac.New(sha256.New, hmacSecret)
	h.Write(filePayload)
	signature := h.Sum(nil) // Получаем ровно 32 байта подписи

	// 5. Склеиваем: [JSON зашифрованных данных] + [32 байта подписи]
	finalData := append(filePayload, signature...)

	// Backup только шифротекста; plaintext в резервную копию не попадает.
	previous, err := readVaultFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(previous) > 0 {
		if err := writeFileAtomic(path+".bak", previous); err != nil {
			return fmt.Errorf("не удалось подтвердить сохранение резервной копии; основной файл не менялся: %v", err)
		}
	}
	return writeFileAtomic(path, finalData)
}

// writeFileAtomic writes in the destination directory, syncs the data, and
// replaces the destination using the platform's atomic replacement operation.
func writeFileAtomic(path string, data []byte) error {
	return writeFileAtomicChecked(path, data, nil)
}

// beforeReplace runs after the temporary file is closed and synced, as close
// to the rename as possible. It cannot make a filesystem compare-and-swap.
func writeFileAtomicChecked(path string, data []byte, beforeReplace func() error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vault-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := syncVaultTempFile(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if beforeReplace != nil {
		if err := beforeReplace(); err != nil {
			return err
		}
	}
	if err := replaceVaultFile(tmpName, path); err != nil {
		return err
	}
	if err := syncVaultDirectory(dir); err != nil {
		return fmt.Errorf("%w: %v", errVaultCommitUncertain, err)
	}
	return nil
}

// LoadVault читает файл, проверяет целостность по HMAC и расшифровывает пароли
func LoadVault(cm *crypto.CryptoManager) (*Vault, error) {
	directory, err := activeVaultStorageDirectory()
	if err != nil {
		return nil, err
	}
	return loadVaultAtDirectory(cm, directory)
}

func loadVaultAtDirectory(cm *crypto.CryptoManager, directory string) (*Vault, error) {
	vaultFileMu.Lock()
	defer vaultFileMu.Unlock()
	primaryPath := filepath.Join(directory, dataFile)
	v, primaryErr := loadVaultFromPath(cm, primaryPath)
	if primaryErr == nil {
		return v, nil
	}
	if !errors.Is(primaryErr, os.ErrNotExist) && !errors.Is(primaryErr, errVaultCorrupt) {
		return nil, primaryErr
	}

	_, backupErr := loadVaultFromPath(cm, primaryPath+".bak")
	if backupErr == nil {
		return nil, errVaultRecoveryAvailable
	}
	if errors.Is(primaryErr, os.ErrNotExist) && errors.Is(backupErr, os.ErrNotExist) {
		// Первый запуск: оба файла отсутствуют.
		return &Vault{Accounts: []Account{}}, nil
	}
	return nil, errors.Join(primaryErr, fmt.Errorf("резервная копия недоступна: %w", backupErr))
}

func readVaultFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > maxVaultFileSize {
		return nil, errVaultCorrupt
	}
	if reparse, err := storagePathIsReparsePoint(path); err != nil || reparse {
		return nil, ErrVaultStorageUnsafe
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
		return nil, ErrVaultStorageUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, maxVaultFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxVaultFileSize {
		return nil, errVaultCorrupt
	}
	return data, nil
}

func loadVaultFromPath(cm *crypto.CryptoManager, path string) (*Vault, error) {
	fileData, err := readVaultFile(path)
	if err != nil {
		return nil, err
	}
	return loadVaultData(cm, fileData)
}

func loadVaultData(cm *crypto.CryptoManager, fileData []byte) (*Vault, error) {
	sigLen := sha256.Size // Размер подписи SHA-256 всегда 32 байта
	if len(fileData) < sigLen {
		return nil, errVaultCorrupt
	}

	// 2. Разделяем данные и подпись
	payload := fileData[:len(fileData)-sigLen]
	receivedSignature := fileData[len(fileData)-sigLen:]

	// 3. Проверяем подлинность файла (HMAC)
	h := hmac.New(sha256.New, hmacSecret)
	h.Write(payload)
	expectedSignature := h.Sum(nil)

	// Безопасное побитовое сравнение подписей (защита от атак по времени)
	if !hmac.Equal(receivedSignature, expectedSignature) {
		return nil, errVaultCorrupt
	}

	// 4. Распаковываем зашифрованную структуру (теперь мы точно знаем, что payload не изменен)
	var encryptedData crypto.EncryptedData
	if err := json.Unmarshal(payload, &encryptedData); err != nil {
		return nil, errVaultCorrupt
	}

	// 5. Расшифровываем
	decryptedJson, err := cm.Decrypt(&encryptedData)
	if err != nil {
		return nil, errVaultWrongPassword // Расшифровка не удалась
	}

	// 6. Превращаем расшифрованный JSON обратно в структуру Vault
	var v Vault
	if err := json.Unmarshal([]byte(decryptedJson), &v); err != nil {
		return nil, errVaultCorrupt
	}

	return &v, nil
}
