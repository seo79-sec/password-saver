# Исследование восстановления доступа с аутентификатором (Этап 1 — прототип и отчёт о совместимости)

Дата исследования: `2026-12-07`  
Ветка: `authenticator-recovery-research` (базовый `origin/main` `ddb394e`)  
Физический стенд Windows: **Windows 11 Pro `26H2` (`10.0.26300`, Build `26300`)**, `webauthn.dll` **`10.0.26100.9278` (API v9)**, Windows SDK `10.0.26100.0`, **AMD fTPM 2.0 (`6.33.0.6`, TPM Spec `1.59`, `Ready For Storage: True`)**, Windows Hello Hardware Authenticator (**AAGUID `08987058-cadc-4b81-b6e1-30de50dcbe96`**, `UVPA = true`), WebView2/Chrome (`extension:prf = true`, `extension:hmacCreateSecret = true`). Внешний USB FIDO2-ключ к стенду не подключён.

---

## 1. Совместимость платформ и типов аутентификаторов

Для восстановления **локально зашифрованного** хранилища без мастер-пароля недостаточно получить от аутентификатора только факт подтверждения пользователя (`true/false`) или одноразовую цифровую подпись. Необходим механизм, который:
1. Требует верификации владельца внутри аутентификатора (**UV: PIN / биометрия / касание**), **и**
2. Возвращает детерминированный высокоэнтропийный ключевой материал (32 байта PRF / `hmac-secret`) либо аппаратно разворачивает (unwrap) 256-битный секрет восстановления, привязанный к конкретной регистрации.

| Механизм / устройство | Платформа и требования | Даёт ключевой материал для расшифрования? | Аппаратная UV (PIN / биометрия / касание) | Статус для PasswordSaver |
| --- | --- | --- | --- | --- |
| **WebAuthn PRF (`hmac-secret`) через Win32 `webauthn.dll` + внешние ключи FIDO2 CTAP2.1** | Windows 10 1903+ / Windows 11 (`webauthn.dll` API v3+ / v6+), USB / NFC | **Да** — детерминированный 32-байтный вывод `HMAC-SHA256(credRandom, salt)` | **Да** (PIN / биометрия + физическое касание ключа) | **Основной целевой вариант №1.** Совместимые модели: **YubiKey 5 Series** (firmware ≥ 5.2, USB-A/C/NFC/Bio), **Nitrokey 3**, **Solo2**, **Token2 FIDO2.1**, **Feitian BioPass/ePass FIDO2** с поддержкой CTAP2 `hmac-secret`. |
| **WebAuthn PRF через Win32 `webauthn.dll` API v8/v9 + Windows Hello (встроенный TPM-аутентификатор)** | Windows 11 **24H2 / 25H2 / 26H2** с обновлениями 2026 года (`webauthn.dll` API v8/v9, `bEnablePrf` / `pPRFGlobalEval` / `pHmacSecret`) | **Да (подтверждено на физическом ПК)** — детерминированный 32-байтный `pHmacSecret`; на более старых Windows 10/11 — **нет** (`bPrfEnabled = FALSE`) | **Да** (Windows Hello PIN / отпечаток / лицо) | **Подтверждено вживую и интегрировано на Этапе 2.** На физическом Windows 11 Pro `26H2` (`Build 26300`) владелец прошёл обе интерактивные команды `auth-recovery-probe.exe webauthn-prf register` и `open` после закрытия процесса (`WEBAUTHN_PRF_REGISTER_OK aaguid=9ddd1817af5a4672a2b93e3dd95000a9 transport=0x10`, `WEBAUTHN_PRF_OPEN_OK bytes=135`). |
| **Windows CNG `Microsoft Platform Crypto Provider` (TPM 2.0 RSA-2048 OAEP)** | Windows 10 / 11 с TPM 2.0 (AMD fTPM, Intel PTT, дискретный TPM 2.0) | **Да** — аппаратный unwrap 256-битного секрета в TPM 2.0 | **Нет по умолчанию** (без отдельного `NCRYPT_PCP_USAGE_AUTH` PIN или UI-политики) | **Проверено межпроцессно на физическом ПК** (Этап 1), но **не рекомендуется как самостоятельный продуктовый способ восстановления** без аппаратной UV: защищает от офлайн-кражи диска, но любой процесс в той же разблокированной сессии Windows может вызвать `NCryptDecrypt` молча. |
| **Windows Hello `Microsoft Passport Key Storage Provider` (NGC) / WinRT `KeyCredentialManager` / `UserConsentVerifier` / WebAuthn без PRF** | Windows 10 / 11 (включая старые сборки без PRF) | **Нет** — только подтверждение (`Verified`) или недетерминированная ECDSA-подпись | **Да** | **Недостаточно для расшифрования локального хранилища** (подробный разбор в разделе 2). |
| **Android-компаньон PasswordSaver (Android Keystore + QR/LAN)** | Android 9+ (API 28+), TEE / StrongBox, переиспользование `mobile/` + `syncpair` | **Да** — 256-битный секрет восстановления хранится под защитой Android Keystore | **Да** (`setUserAuthenticationRequired(true)` + `unlockedDeviceRequired` + явное подтверждение отпечатка) | **Резервный кроссплатформенный вариант** для пользователей со старой Windows без PRF и без USB-ключа (подробная оценка в разделе 3). |

---

## 2. Результаты проверки на физическом Windows 11 и ограничения API без ключевого материала

### Что фактически проверено на физическом ПК (`Windows 11 Pro 26H2 Build 26300`)

1. **Неинтерактивная диагностика Win32 `webauthn.dll` (`internal/authrecovery/webauthn_windows.go`, `cmd/auth-recovery-probe probe`):**
   - `WebAuthNGetApiVersionNumber()` = **`9`** (`WEBAUTHN_API_VERSION_9`, сверено по локальному заголовку Windows SDK `10.0.26100.0\um\webauthn.h`).
   - `WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable()` = **`true`**.
   - `WebAuthNGetAuthenticatorList()` вернул 1 активный аутентификатор: **`"Windows Hello"`**, ID/AAGUID **`08987058cadc4b81b6e130de50dcbe96`**, `locked = false`.
   - Chromium/WebView2 `PublicKeyCredential.getClientCapabilities()` подтвердил `"extension:prf": true`, `"extension:hmacCreateSecret": true`, `"userVerifyingPlatformAuthenticator": true`.
   - **Почему для Wails выбран прямой вызов Win32 `webauthn.dll` из Go, а не `navigator.credentials` в WebView2:** Wails обслуживает UI на `http://wails.localhost`, а прямой вызов из Go удерживает 32-байтный вывод PRF строго в Go RAM (с немедленным `clear()` после HKDF-SHA256) и никогда не передаёт ключевой материал в JavaScript/WebView2.

2. **Проверка `Microsoft Passport Key Storage Provider` (Windows Hello NGC):**
   - `NCryptOpenStorageProvider("Microsoft Passport Key Storage Provider")` → `0x00000000`.
   - `NCryptCreatePersistedKey(..., "RSA", ...)` → **`0x80090027` (`NTE_INVALID_PARAMETER`)**. Подтверждено эмпирически: NGC/Passport предназначен для подписи/аутентификации, а не для произвольного аппаратного расшифрования секретов.

3. **Межпроцессный тест на физическом TPM 2.0 (`TestPhysicalWindowsWebAuthnProbeAndCrossProcessTPMPrototype`, `cmd/auth-recovery-probe tpm`):**
   - **Процесс 1 (`tpm register`):** создал постоянный аппаратный ключ RSA-2048 в `Microsoft Platform Crypto Provider` (AMD fTPM 2.0 `6.33.0.6`), обернул `(profileID || recoverySecret)` (48 байт) через аппаратный RSA-OAEP-SHA256 (обнаружен важный аппаратный нюанс: AMD TPM 2.0 отклоняет произвольный двоичный `pbLabel` с нулевыми байтами, поэтому привязка `profileID` помещена внутрь 48-байтного RSA-OAEP plaintext с пустым label), зашифровал реальный синтетический v2-контейнер `cryptov2` и **полностью завершился**.
   - **Процесс 2 (`tpm open`, новый процесс ОС после закрытия):** открыл ключ в TPM 2.0, развернул секрет восстановления, проверил `profileID` и расшифровал синтетический v2-контейнер (`TPM_OPEN_OK`).
   - **Процесс 3 (`tpm revoke`) и Процесс 4 (`tpm open`):** удаление ключа через `NCryptDeleteKey` сделало дальнейшее открытие невозможным (чистый отказ без утечки открытого текста).

4. **Живое подтверждение WebAuthn PRF на физическом Windows 11 (гейт Этапа 2 пройден `2026-12-07`):**
   - Владелец на физическом стенде Windows 11 Pro `26H2` (`Build 26300`, `webauthn.dll 10.0.26100.9278` API v9) выполнил оба процесса через системный диалог Windows Hello:
     - Процесс 1 (`auth-recovery-probe.exe webauthn-prf register $dir`): `WEBAUTHN_PRF_REGISTER_OK profile=b5aec0a20541676256704025bb6ea0e4 aaguid=9ddd1817af5a4672a2b93e3dd95000a9 transport=0x10` (`WEBAUTHN_CTAP_TRANSPORT_INTERNAL` — встроенный платформенный аутентификатор Windows Hello).
     - Процесс 2 (`auth-recovery-probe.exe webauthn-prf open $dir`, после полного завершения процесса регистрации): `WEBAUTHN_PRF_OPEN_OK bytes=135` — синтетический зашифрованный `cryptov2`-контейнер успешно открылся после перезапуска!

### Чего НЕ хватает API, возвращающим только подтверждение пользователя или подпись

Если API (`UserConsentVerifier`, `Microsoft Passport KSP`, старый Windows Hello без `hmac-secret`, WebAuthn без PRF) возвращает только `Verified` или ECDSA-подпись:
- **Что это даёт:** доказательство присутствия пользователя для **онлайн-сервера** (сервер проверяет подпись и выдаёт ключ) или разблокировку уже открытого в памяти ключа, либо аудит-подтверждение действия.
- **Чего не хватает для офлайн-хранилища PasswordSaver:** ECDSA-подпись использует случайный nonce `k` на каждый вызов и не является детерминированным секретом. Локальное приложение не имеет доверенного удалённого сервера, хранящего DEK. Если просто положить ключ в файл и проверять `if UserConsentVerifier() == OK { openFile() }`, это лишь **видимость защиты** — любой процесс/злоумышленник с доступом к файлу просто обойдёт проверку `if` и прочитает ключ напрямую. Для реального криптографического открытия зашифрованного хранилища необходим либо **PRF / `hmac-secret`**, либо **аппаратный unwrap с защитой PIN/биометрией внутри защищённого элемента**.

---

## 3. Вариант с Android-компаньоном PasswordSaver (Android Keystore)

Если у пользователя старая Windows 10/11 без Windows Hello PRF и нет аппаратного FIDO2-ключа, надёжным резервным путём является Android-компаньон (развитие уже проверенного в `mobile/` проекта на Android 9+ / API 28+).

### Хранение секрета на Android
- При регистрации с разблокированного Windows (со свежим мастер-паролем и действующим TOTP) генерируется независимый 256-битный секрет восстановления `K_rec` (тот же формат, что у recovery slot v2).
- `K_rec` передаётся на телефон по уже проверенному в `internal/qrtransfer` и `internal/syncpair` аутентифицированному каналу (TLS 1.3 с SHA-256 pin в QR + взаимная сверка отпечатка запроса, без интернета, в локальной сети).
- На Android `K_rec` шифруется неэкспортируемым ключом AES-256-GCM в **Android Keystore** (TEE / StrongBox) с флагами:
  - `setUserAuthenticationRequired(true)` (требует свежую биометрию / PIN экрана через `BiometricPrompt.CryptoObject` перед каждым расшифрованием, без длительного окна кэширования);
  - `setUnlockedDeviceRequired(true)` (ключ недоступен при заблокированном экране);
  - `setInvalidatedByBiometricEnrollment(true)` (опционально для защиты от добавления чужого отпечатка).
- На телефоне хранится **только** обёрнутый `K_rec` + метаданные (`profileID`, `slotID`, дата регистрации), **без** самих паролей, без мастер-пароля и без TOTP-секрета.

### Протокол подтверждения при восстановлении (Windows заблокирован)
1. На экране восстановления Windows пользователь выбирает «Восстановить через Android-компаньон». Windows генерирует одноразовую сессию (эфемерный TLS 1.3 + эфемерный X25519/HPKE ключ + короткий TTL 3 минуты) и показывает QR-код с `profileID`, `slotID`, IPv4:port и SHA-256 pin сертификата (как в `internal/qrtransfer`).
2. Телефон сканирует QR, проверяет совпадение `profileID` и `slotID`, запрашивает у владельца **нативную биометрию/PIN через `BiometricPrompt.CryptoObject`** и показывает код сверки (12 цифр, привязанный к TLS pin и эфемерному ключу Windows).
3. Пользователь сверяет код на Windows и Android и явно подтверждает выдачу секрета. Телефон разворачивает `K_rec` из Android Keystore, шифрует его в одноразовый HPKE-конверт для эфемерного ключа Windows и отправляет по локальной сети; память на телефоне очищается.
4. Windows получает `K_rec`, проверяет расшифрование выбранного v2-контейнера (основного или `.bak`), **явно применяет политику TOTP** (6-значный код проверяется отдельно после расшифрования и никогда не участвует в KEK), запрашивает новый мастер-пароль и выполняет штатную двухшаговую запись (`Prepare` → `Confirm`) с ротацией DEK и расходованием использованного слота.

### Оценка рисков потери/кражи телефона (до реализации)
- **Телефон потерян или украден в заблокированном виде:** злоумышленник не может извлечь `K_rec` из Android Keystore (`unlockedDeviceRequired` + `BiometricPrompt`), а без самого файла `vault.v2.enc` на ПК и без TOTP (если включён) один телефон не даёт доступа к паролям. Владелец с ПК немедленно отзывает регистрацию (замена DEK/слота восстановления).
- **Телефон потерян, когда мастер-пароль ТОЖЕ забыт:** если у владельца нет другого способа восстановления (`PSRS1` 2-из-3 долей или `PSRK1`), доступ восстановить невозможно — поэтому UI должен прямо рекомендовать иметь доли `PSRS1` вне зависимости от телефона/аутентификатора.
- **Сброс телефона к заводским настройкам / смена телефона:** ключ Android Keystore не переносится в облачные бэкапы (`allowBackup=false`), секрет теряется вместе с телефоном; владелец переподключает новый телефон из разблокированных настроек Windows.
- **Злоумышленник получил доступ к ПК И разблокированному телефону:** если у него нет TOTP (или TOTP-приложение на том же телефоне), он сможет сбросить мастер-пароль — поэтому в документации нужно явно предупреждать **не хранить TOTP и секрет восстановления на одном устройстве без дополнительной защиты**.

---

## 4. Архитектура Этапа 2 и ограничения активной v3-копии

### Протокол и обёртка для локального v2 (`internal/authrecovery/wrapper.go`)
- Отдельная версионированная обёртка (`passwordsaver-auth-recovery`, `version: 1`) привязывается через AES-256-GCM AAD к `profileID` (16 случайных байт профиля), `method` (`webauthn-prf-v1`), `authenticatorID` (AAGUID), `credentialID`, `prfSalt` (32 байта), `wrapSalt` (32 байта) и `wrapNonce` (12 байт).
- Регистрация выполняется только из разблокированного v2-хранилища со **свежим мастер-паролем и действующим TOTP**.
- Для независимости от `PSRK1` / `PSRS1` (чтобы существующие ключ и 2-из-3 доли оставались рабочими одновременно с аутентификатором!) на Этапе 2 потребуется отдельный слот обёртки DEK (либо `version: 4` контейнера v2 с дополнительным полем `authRecovery` в AAD, либо независимая обёртка с синхронизированной ротацией DEK).
- На экране восстановления сохраняется штатная последовательность: **подтвердить аутентификатор → проверить зашифрованную копию (основную или `.bak`) → проверить TOTP (если включён) → задать новый мастер-пароль → отдельно подтвердить запись (`Prepare` / `Confirm` / `Cancel`)**. Шестизначный TOTP-код никогда не используется как ключ расшифрования.

### Совместимость с активной v3-копией (`v3_replica_key.go`, `v3_devices.go`)
Анализ кода выявил жёсткое криптографическое ограничение, из-за которого **первую версию восстановления с аутентификатором НЕЛЬЗЯ включать для активной v3-копии без отдельного редизайна иерархии ключей v3**:
1. В `v3_devices.go:511` метаданные рабочей копии `v3-workspace/workspace.v2.enc` (содержащие `Confirmed.Binding`, `EpochKey`, `Membership`, `RelayURL`, `Token` и `WrappedKey`) зашифрованы напрямую **мастер-паролем** (`a.v2Session.engine.Unlock(password, data)`), а НЕ через recovery slot.
2. В `crypto/v2/replica_key.go:24-71` ключ базы SQLite (`exchange.sqlite` / `replica.sqlite`) обёрнут (`WrappedKey`) на **DEK v2-контейнера** (`s.dek`).
3. При сбросе забытого мастер-пароля v2 генерируется **новый DEK** и устанавливается **новый мастер-пароль**. Поскольку старый пароль забыт, `v3-workspace/workspace.v2.enc` невозможно расшифровать, а из-за смены `s.dek` невозможно открыть `WrappedKey` для `exchange.sqlite` — при этом якорь (`Binding`), `Cursor` и неотправленная локальная очередь (`Journal`) находятся внутри зашифрованного `exchange.sqlite`.
4. **Вывод для области первой версии:** область v1 восстановления с аутентификатором — **строго локальное хранилище v2** (с сохранением существующего запрета `errDeviceRekey` при активной v3-копии, как у `PSRK1`/`PSRS1`). Поддержка активной v3-копии возможна только в отдельной задаче после перевода `workspace.v2.enc` на шифрование через v2-DEK (вместо пароля) и переупаковки `WrappedKey` без изменения якоря и очереди `exchange.sqlite`.

---

## 5. Покрытие тестами (Этап 1)

- `go test -race ./internal/authrecovery ./cmd/auth-recovery-probe ./crypto/v2 -count=1 -v` — **PASS**:
  - `TestWebAuthnPRFWrapperRoundTripForeignAuthenticatorAndProfileBinding`: регистрация, сериализация, проверка отсутствия мастер-пароля/ключа/сырого PRF в файле обёртки, повторное открытие после перезапуска, отказ чужому аутентификатору, отказ чужому `profileID`, отказ при подмене метаданных AAD.
  - `TestRecoveryScenariosCancelMissingRevokedOldBackupAndTOTPIndependence`: отмена, отсутствие устройства, отозванная/заменённая регистрация, восстановление старого бэкапа только подходящей обёрткой, явный запрет 6-значного TOTP в качестве ключа расшифрования, регрессия Шамира (`PSRS1`) и одиночного ключа (`PSRK1`).
  - `TestPhysicalWindowsWebAuthnProbeAndCrossProcessTPMPrototype`: живой опрос `webauthn.dll` API v9 + `WebAuthNGetAuthenticatorList` на физическом Windows 11 Pro `26H2`, плюс реальный 4-процессный цикл на физическом AMD TPM 2.0 (`register` → выход → `open` в новом процессе → `revoke` → отказ после отзыва).
- Регрессия `go test -race . -run 'TestRecovery|TestV2Recovery|TestTOTP'` — **PASS**.

## 6. Решение по переходу к Этапу 2 и статус интеграции

Согласно критерию готовности (*«Открой отдельный PR интеграции только для фактически работающего и проверенного варианта»*):
- **Этап 1** (PR #82, `authenticator-recovery-research`) зафиксировал исследование, прототип `internal/authrecovery` и CLI `cmd/auth-recovery-probe`.
- **Живой гейт пройден `2026-12-07`:** владелец подтвердил прохождение `webauthn-prf register` и `webauthn-prf open` после закрытия процесса на физическом Windows 11 Pro `26H2` с Windows Hello (`AAGUID 9ddd1817-af5a-4672-a2b9-3e3dd95000a9`, `transport=0x10`, `WEBAUTHN_PRF_OPEN_OK bytes=135`).
- **Этап 2 (`v2-webauthn-prf-recovery`)** интегрирован в продуктовый контейнер `crypto/v2` (ревизия `4`, слот `authRecovery` в AAD с сохранением совместимости и независимой работы `PSRK1` / 2-из-3 долей `PSRS1`), Go-бэкенд (`v2_auth_recovery.go`) и диалог `RecoveryKeyDialog.svelte` для локальных профилей v2 (с сохранением запрета `errDeviceRekey` для активных v3-копий).
