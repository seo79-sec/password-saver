## 3.0 — быстрый доступ к Windows Hello и регистрации отпечатка

В настройках Windows добавлен запуск системной регистрации отпечатка и прямой переход к подключению или замене аутентификатора для входа и восстановления v2/v3. Существующие WebAuthn PRF и проверка TOTP сохранены. Проверка на физическом сканере ожидается.

## 3.0 — системный трей Windows, сворачивание в трей, автоблокировка при сворачивании и финальная сборка Wails x64 (PR #97, `pr97-windows-tray-and-final-build`), 2026-12-10

Ветка `pr97-windows-tray-and-final-build` (PR #97, финальный этап серии Desktop 3.0 от актуального `origin/main` `cd4491c` после PR #96) завершает доводку десктопного клиента Windows:

- **Нативный системный трей Windows (`internal/ossec/tray_windows.go`, `tray_other.go`, `tray_types.go`, `ossec.go`):**
  - Реализована чистая Win32-интеграция через `Shell_NotifyIconW` (без сторонних CGO-зависимостей и без `unsafeptr`-предупреждений `go vet`), проверено точное выравнивание структуры `NOTIFYICONDATAW` на x64 (`976` байт).
  - Выделенный OS-поток регистрирует иконку приложения, обрабатывает перезапуск Проводника (`TaskbarCreated`), левый/двойной клик («Открыть») и правый клик с нативным контекстным меню: **«Открыть PasswordSaver»**, **«Заблокировать хранилище»**, **«Выход»**.
  - Корректно деградирует с `ErrTrayUnavailable` в headless/CI-сессиях без `Shell_TrayWnd`.
- **Сворачивание в трей и блокировка при сворачивании (`os_security.go`, `app.go`, `main.go`, `WindowBar.svelte`, `SettingsView.svelte`, `App.svelte`):**
  - Расширен `OSSecurityStatus` полями `trayAvailable`, `minimizeToTray`, `lockOnMinimize`; экспортированы Wails-методы `SetMinimizeToTray`, `SetLockOnMinimize`, `HandleWindowMinimise`, `QuitApp`.
  - В «Настройки → Защита среды Windows» добавлены переключатели «Сворачивать в системный трей Windows» и «Блокировать хранилище при сворачивании окна».
  - Кнопка сворачивания в кастомном заголовке (`WindowBar.svelte`) и `OnBeforeClose` (`main.go`) при включённых опциях блокируют хранилище (с очисткой RAM и буфера обмена) и скрывают окно в трей; пункт «Выход» в трее (`QuitApp`) завершает процесс полностью.

### Автоматические проверки и финальная сборка

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 ./internal/ossec` — PASS; `go test -race -count=1 . -run 'TestLoginV2WithAuth|TestOSSecurityControls|TestSystemTrayMinimizeToTray'` — PASS; полный `go test -count=1 ./...` — **PASS (все 15 пакетов)**.
- Frontend и E2E: `npm --prefix frontend test` — **28/28 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **115/115 PASS** (включая расширенный `frontend/e2e/os-security-and-hello-login.spec.js`).
- Производственная сборка Windows x64: `wails build -platform windows/amd64 -skipbindings -s` (Wails CLI v2.12.0) — **OK** (`build/bin/password-saver.exe`, 21.97 МБ, собран за 5.04 с; `build/windows/installer/project.nsi` готов к сборке NSIS-установщика в CI).

## 3.0 — визуальный редизайн, мастер-детальный инспектор записей, офлайн-аватары доменов и индикаторы гигиены (PR #96, `pr96-visual-redesign-master-detail`), 2026-12-10

Ветка `pr96-visual-redesign-master-detail` (PR #96, от актуального `origin/main` `837127c` после PR #95) доводит визуальную часть десктопного клиента до уровня современного менеджера паролей при полном отсутствии внешних сетевых запросов и полной обратной совместимости:

- **Офлайн-аватары сервисов и доменов (`ServiceAvatar.svelte`, `ui.js`, `tokens.css`):**
  - Детерминированная генерация иконок и монограмм (поддержка латиницы и кириллицы) с 8 подобранными высококонтрастными палитрами для светлой и тёмной тем; распознавание локальных сигнатур (GitHub, банки/финансы, почта, соцсети, игры) без единого сетевого запроса (домены пользователя никогда не утекают вовне).
- **Мастер-детальный инспектор записи (`PasswordDetailPanel.svelte`, `PasswordList.svelte`, `PasswordRow.svelte`, `App.svelte`, `style.css`):**
  - Клик по записи в списке открывает боковую карточку-инспектор (`.master-detail-grid.has-detail`) с крупным аватаром, тегами категории/домена, переключением избранного, копированием логина/пароля/URL/заметок, 4-сегментной шкалой стойкости (`~N бит`), честными предупреждениями о повторе пароля и возрасте > 180 дней, встроенным живым 2FA-кодом с прогресс-баром обратного отсчёта и сворачиваемой историей паролей.
  - Инспектор закрывается по `Escape` или кнопке закрытия и гарантированно очищается вместе со всеми секретами в `clearSensitiveState()` при блокировке/выходе.
- **Индикаторы гигиены и центр безопасности (`PasswordRow.svelte`, `SecurityCenter.svelte`, `ui.js`):**
  - В каждой строке списка добавлен компактный цветовой индикатор стойкости пароля с подсказкой и пометкой рисков (повтор/возраст).
  - В «Центре безопасности» добавлены сводный **«Индекс гигиены»** (`vaultHealthScore`) и индикатор статуса **«Защита Windows»** с переходом в настройки.

### Автоматические проверки

- Frontend и E2E: `npm --prefix frontend test` — **28/28 PASS** (включая тесты `serviceAvatar`, `accountHealthFlags`, `vaultHealthScore`, `formatUpdatedDate`); `npm --prefix frontend run build` — OK; Playwright E2E — **115/115 PASS** (включая новый `frontend/e2e/master-detail-redesign.spec.js` и полную регрессию).
- Go: `go vet ./...` — PASS; `go build -o NUL .` (с встраиванием нового `frontend/dist`) — PASS.

## 3.0 — защита уровня ОС Windows и ежедневный вход через Windows Hello / WebAuthn PRF (PR #95, `pr95-windows-os-security-and-hello-unlock`), 2026-12-10

Ветка `pr95-windows-os-security-and-hello-unlock` (PR #95, от актуального `origin/main` `f53f317` после PR #94) добавляет нативную защиту десктопного клиента на уровне ОС Windows и ежедневную разблокировку локального v2-хранилища через зарегистрированный аутентификатор Windows Hello / FIDO2:

- **Пакет `internal/ossec` (`ossec.go`, `screen_windows.go`, `clipboard_windows.go`, `session_lock_windows.go`, `*_other.go`, `ossec_windows_test.go`):**
  - Защита окна от захвата экрана и скриншотов через `SetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE` с откатом на `WDA_MONITOR`) с проверкой владения PID процесса.
  - Защищённый буфер обмена Windows (`CopySecretToClipboard`, `ClearSecretFromClipboardIfUnchanged`): выставляет официальные маркеры `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadToCloudClipboard = 0`, чтобы скопированные секреты не попадали в историю `Win+V` и облачную синхронизацию Windows; очищает буфер только если содержимое не менялось.
  - Монитор блокировки сессии и сна Windows (`StartSessionLockMonitor`): выделенный `LockOSThread` + скрытое `HWND_MESSAGE`-окно с `WTSRegisterSessionNotification` (`WTS_SESSION_LOCK`, `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT`) и `WM_POWERBROADCAST` (`PBT_APMSUSPEND`) с корректной идемпотентной остановкой при завершении приложения.
- **Интеграция OS Security в `App` (`os_security.go`, `app.go`, `main.go`):**
  - Автоматический запуск защиты от захвата экрана (с безопасными ретраями появления HWND) и монитора блокировки Windows при `startup`, корректная остановка и очистка в `shutdown` (`OnShutdown`).
  - При срабатывании `Win+L` / отключения консоли / ухода в сон (если опция включена) немедленно вызывается `Logout()` с очисткой RAM и буфера обмена, а в UI отправляется событие `os-locked`.
  - Экспортированы Wails-методы `GetOSSecurityStatus`, `SetScreenCaptureProtection`, `SetLockOnOSLock`, `CopySecretToClipboard` с отслеживанием поколения таймера автоочистки и немедленной очисткой секрета при `Logout()`.
- **Ежедневный вход через Windows Hello / WebAuthn PRF (`crypto/v2/auth_recovery.go`, `v2_auth_recovery.go`, `App.svelte`, `SettingsView.svelte`):**
  - В `crypto/v2` добавлен `UnlockWithAuthRecovery(prfOutput, expectedProfileID, serialized)`, возвращающий непрозрачную `*Session` с DEK (без удержания пароля и без нарушения сохранения `AuthRecoverySlot` при последующих записях).
  - В `App` добавлен `LoginV2WithAuth()` по трёхфазной схеме без удержания мьютексов во время системного окна WebAuthn: проверяет отсутствие v3-рабочей копии (`errDeviceRekey`), неизменность файла, совпадение `ProfileID` в постоянном времени и **никогда не обходит 2FA** (при включённом TOTP возвращает `needsTOTP = true` и оставляет хранилище заблокированным до `Verify2FA`).
  - На экране входа появляется кнопка «Войти через Windows Hello / FIDO2» (если слот настроен для локального v2), а в «Настройках» — блок «Защита среды Windows» с переключателями защиты от захвата экрана и автоблокировки по `Win+L`/сну.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 ./internal/ossec ./crypto/v2` — PASS; `go test -race -count=1 . -run 'TestLoginV2WithAuth|TestOSSecurityControls|TestAuthRecovery'` — PASS; полный `go test -count=1 ./...` — PASS (все 15 пакетов).
- Frontend и E2E: `npm --prefix frontend test` — **27/27 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **114/114 PASS** (включая новый `frontend/e2e/os-security-and-hello-login.spec.js` и полную регрессию).

## 3.0 — бесшовное автооткрытие рабочей копии v3 и безопасный CSV-импорт из браузеров (PR #94, `pr94-seamless-v3-login-csv-import`), 2026-12-10

Ветка `pr94-seamless-v3-login-csv-import` (PR #94, от актуального `origin/main` `406ad09` после PR #93) устраняет повторный ввод пароля для пользователей с активной синхронизацией v3 и добавляет безопасный локальный импорт CSV из популярных браузеров и менеджеров паролей:

- **Бесшовное автооткрытие рабочей копии v3 (`v3_auto_open.go`, `v2_wails.go`, `app.go`):**
  - При входе без 2FA (`LoginV2`) рабочая копия v3 открывается автоматически сразу после проверки мастер-пароля.
  - При включённой 2FA `LoginV2` подготавливает только непрозрачные сессии `crypto/v2` (`pendingV3Workspace`) без сохранения открытого мастер-пароля и без открытия SQLite до подтверждения 2FA; сразу после успешного `Verify2FA` SQLite-реплика открывается автоматически (`activatePendingV3LoginLocked`), а при отмене/выходе/тайм-ауте всё очищается.
- **Безопасный локальный CSV-импорт (`csv_import.go`, `CSVImportDialog.svelte`, `StorageView.svelte`, `App.svelte`):**
  - Автоопределение форматов **Chrome / Edge**, **Firefox**, **Bitwarden** и **KeePass / Generic CSV** (снятие UTF-8 BOM, поддержка запятой и точки с запятой, фильтрация не-логин записей Bitwarden, перенос URL, заметок, категории, избранного и TOTP).
  - Жёсткие лимиты безопасности: нативный диалог выбора файла, запрет файлов внутри папки хранилища, лимиты 4 МБ / 5000 строк, очистка небезопасных схем URL и невалидных TOTP, отсутствие открытых паролей в `CSVImportPreview` JSON, одноразовый токен подтверждения с 5-минутным TTL (`SelectAndPreviewCSVImport`, `ConfirmCSVImport`, `CancelCSVImport`).
  - В диалоге предпросмотра дубликаты автоматически сняты, конфликты пароля подсвечены, добавлены быстрые кнопки «Только новые» / «Выбрать все» и напоминание удалить открытый CSV-файл после импорта; работает и для локального v2, и для активной копии v3.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 . -run 'TestSeamlessV3AutoOpen|TestCSVImportFormats|TestParseBrowserCSV|TestV3Recovery|TestAccountDetails|TestDevicesUIBoundaryLifecycle'` — PASS; полный `go test -count=1 ./...` — PASS (все 14 пакетов).
- Frontend и E2E: `npm --prefix frontend test` — **27/27 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **112/112 PASS** (включая новый `frontend/e2e/csv-import.spec.js` и полную регрессию).

## 3.0 — расширенная карточка записи, встроенный TOTP, генератор фраз и горячие клавиши (PR #93, `pr93-rich-records-totp-passphrase-hotkeys`), 2026-12-10

Ветка `pr93-rich-records-totp-passphrase-hotkeys` (PR #93, от актуального `origin/main` `2fefdc6` после PR #92) расширяет карточку записи до полноценного менеджера паролей при полной обратной совместимости со старыми v2- и v3-хранилищами:

- **Модель данных и Go-бэкенд (`vault.go`, `vault_v2.go`, `app.go`, `account_details.go`, `account_details_test.go`):**
  - В `Account` добавлены опциональные (`omitempty`) поля `URL`, `Notes`, `Favorite`, `TOTPSecret` и `PasswordHistory` (до 5 последних паролей записи с датой изменения), с полной очисткой в `wipeVault` и глубоким копированием в `cloneVault`; совместимо с синхронизацией v3 (`syncmerge`/`replicastore`).
  - Добавлены Wails-методы `AddAccountDetails`, `UpdateAccountDetails`, `ToggleAccountFavorite`, `GetAccountTOTPCode` и `GeneratePassphrase`.
  - Валидация отклоняет опасные схемы URL (`javascript:`, `data:`, `file:`, `ftp:`), управляющие символы, слишком длинные поля (> 512 символов URL / > 4000 заметки) и некорректные TOTP-секреты; принимаются как Base32-ключи, так и ссылки `otpauth://totp/...`.
  - Генератор парольных фраз (`GeneratePassphrase`) использует `crypto/rand` и словарь из 256 однозначных слов (4–8 слов, выбор разделителя, опциональное двузначное число).
- **UI и горячие клавиши (`PasswordEditor.svelte`, `PasswordRow.svelte`, `PasswordList.svelte`, `SearchAndFilters.svelte`, `App.svelte`, `ui.js`, `security.js`):**
  - В редакторе записи добавлены шкала стойкости пароля (биты энтропии), URL, заметки, «В избранное», поле TOTP с переключением видимости, две вкладки генератора («Символы» с опцией «Без 0/O, 1/l/I» и «Парольная фраза») и сворачиваемая «История паролей» с копированием.
  - В списке записей появились звёздочка избранного (избранные закрепляются сверху + фильтр «Избранное»), копируемый домен URL, поиск по URL и заметкам, а также встроенный живой 2FA-код с таймером обратного отсчёта прямо в строке записи.
  - Добавлены глобальные горячие клавиши: `Ctrl+F` (поиск), `Ctrl+N` (новая запись), `Ctrl+L` (мгновенная блокировка).

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 . -run 'TestAccountDetails|TestAccountInputSanitization|TestGeneratePassphrase|TestV3Recovery|TestTwoFA|TestRecovery'` — PASS; полный `go test -count=1 ./...` — PASS (все 14 пакетов).
- Frontend и E2E: `npm --prefix frontend test` — **27/27 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **111/111 PASS** (включая новый `frontend/e2e/rich-records.spec.js` и полную регрессию).

## 3.0 — безопасное восстановление мастер-пароля для активной рабочей копии v3 (PR #92, `pr92-v3-workspace-recovery`), 2026-12-09

Ветка `pr92-v3-workspace-recovery` (PR #92, от актуального `origin/main` `b0a595a` после PR #91) снимает главный пробел многоустройственной синхронизации — невозможность восстановить забытый мастер-пароль при активной рабочей копии v3 — без изменения формата контейнера v2 и без нарушения изоляции `errDeviceRekey` для локальных v2-методов:

- **Криптографические помощники (`crypto/v2/recovery_key.go`, `recovery_key_test.go`):**
  - Добавлены `EncryptWithProvidedRecoveryKey` (запечатывание сопутствующих контейнеров тем же пользовательским 256-битным `PSRK1` с независимыми DEK, Argon2id/HKDF-солями и AEAD-nonce) и `UnlockWithRecoveryKey` (открытие контейнера по `PSRK1` в непрозрачную `Session`, позволяющую развернуть и переобернуть `WrappedKey` SQLite-реплики без утечки сырого DEK за пределы `crypto/v2`).
- **Атомарное восстановление рабочей копии v3 (`v3_recovery.go`, `v3_recovery_test.go`, `app.go`, `v2_session.go`, `v2_wails.go`, `v2_emergency_kit.go`):**
  - Выпуск и управление v3-ключом при разблокированной сессии: `CreateV3RecoveryPaperKeyKit`, `CreateV3RecoverySharesKit`, `VerifyV3RecoveryKey`, `VerifyV3RecoveryShares`, `DisableV3Recovery` — атомарно перевыпускают DEK `vault.v2.enc`, переобёртывают `WrappedKey` SQLite-реплики под новый DEK и привязывают тот же `PSRK1` к `v3-workspace/workspace.v2.enc` (и `local.v2.enc`, если локальная копия активна), с откатом при ошибке записи и обновлением живых сессий в памяти.
  - Сброс забытого мастер-пароля на экране входа: `PrepareV3RecoveryKeyReset`, `PrepareV3RecoverySharesReset`, `ConfirmV3RecoveryReset`, `ConfirmV3RecoveryResetWithHint`, `CancelV3RecoveryReset` — проверяют ключ/доли на обоих контейнерах, проверяют TOTP или резервный код 2FA (со сжиганием кода), предварительно проверяют открытие SQLite-реплики `replica.sqlite` / `exchange.sqlite` по развёрнутому ключу и атомарно переводят все файлы на новый мастер-пароль, сохраняя все записи и состояние обмена.
  - Исправлено сжигание одноразовых резервных кодов 2FA при входе (`Verify2FA` → `saveAuthMetadata`) в профилях с активной рабочей копией v3.
  - В `VaultPublicStatus` добавлен несекретный флаг `v3WorkspacePresent`, в `RecoveryReadiness` — `v3RecoveryConfigured` с честным расчётом готовности для v3.
- **UI и биндинги (`SecurityView.svelte`, `RecoveryKeyDialog.svelte`, `App.svelte`, `security.js`, Wails-биндинги):**
  - В карточке «Надёжность восстановления» для активной v3-копии отображается статус ключа восстановления v3 и прямые кнопки выпуска Paper Key v3 + QR, трёх долей v3 с QR, проверки и отключения.
  - На экране входа диалог «Восстановление по ключу» автоматически определяет v3-копию (`v3WorkspacePresent`) и проводит сброс через v3-эндпоинты.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 ./crypto/v2` — PASS; `go test -race -count=1 . -run 'TestV3Recovery|TestRecoveryReadiness|TestCreatePaperKeyKit|TestTwoFA|TestAuthRecovery|TestRecovery'` — PASS (включая полный цикл v3 SQLite + 2FA backup code + сброс пароля + переоткрытие `OpenV3Devices` в `v3_recovery_test.go`); полный `go test -count=1 ./...` — PASS (все 14 пакетов).
- Frontend и E2E: `npm --prefix frontend test` — **26/26 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **110/110 PASS** (включая новый `frontend/e2e/v3-recovery.spec.js` и полную регрессию).

## 3.0 — карточка «Надёжность восстановления» и экстренный лист с QR / Paper Key (PR #91, `pr91-recovery-readiness-emergency-kit`), 2026-12-09

Ветка `pr91-recovery-readiness-emergency-kit` (PR #91, от актуального `origin/main` `c844e14` после PR #89 и PR #90) добавляет честную диагностику готовности к восстановлению и печатные QR-листы (Paper Key и 3 карточки долей Шамира) без изменения формата контейнера v2 и без сохранения открытых ключей на диск:

- **Go-бэкенд (`v2_emergency_kit.go`, `v2_emergency_kit_test.go`):**
  - `GetRecoveryReadiness`: возвращает только несекретные флаги и счётчики для открытого хранилища (`v2Active`, `v3Blocked`, наличие ключа/долей `RecoverySlot`, подключённого WebAuthn PRF и его метки, статус 2FA и остаток резервных кодов, наличие подсказки к мастер-паролю и `.bak`), вычисляет честный уровень готовности (`low` / `medium` / `high`, балл `0–100`) и конкретные рекомендации на русском.
  - `CreatePaperKeyKit`: выпускает одиночный 256-битный ключ восстановления (`PSRK1-...`) через штатный путь `manageRecoveryKey(..., recoveryKeyCreate)`, локально генерирует QR-код PNG (`go-qrcode`) и несекретный 8-символьный идентификатор листа (`KeyID`, Crockford Base32 из доменного SHA-256) для сверки распечаток; открытый ключ на диск не пишется.
  - `CreateRecoverySharesKit`: выпускает 3 доли Шамира (2 из 3, `PSRS1-...`), каждую со своим индивидуальным QR-кодом PNG и общим `KitID` для раздельной печати и хранения; при активной v3-копии оба метода блокируются прежним `errDeviceRekey`.
- **UI, печать и биндинги (`SecurityView.svelte`, `RecoveryKeyDialog.svelte`, `App.svelte`, `style.css`, Wails-биндинги):**
  - В разделе «Безопасность» добавлена карточка **«Надёжность восстановления»** с индикатором уровня (`Высокая` / `Средняя` / `Низкая`), чек-листом настроенных факторов, рекомендациями и быстрыми кнопками выпуска Paper Key + QR, трёх долей с QR, подключения WebAuthn PRF и сухой проверки («Проверить ключ/доли»).
  - В `RecoveryKeyDialog.svelte` добавлены режимы `paper-key` и `shares-kit` с печатным экстренным листом (`.emergency-print-sheet` + `@media print`), строкой для рукописных заметок и очисткой ключей/QR при закрытии и автоблокировке; прежние режимы (`create`, `verify`, `disable`, `auth-register`, `auth-disable`, `recover`, `reset-2fa`) полностью сохранены.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 . -run 'TestRecoveryReadiness|TestCreatePaperKeyKit|TestCreateRecoverySharesKit|TestEmergencyKitBlocked|TestTwoFA|TestRecovery|TestAuthRecovery|TestV2Recovery|TestWindowsHello|TestMasterPasswordHint'` — PASS (включая 4 новых теста в `v2_emergency_kit_test.go`); полный `go test -count=1 ./...` — PASS (все 14 пакетов).
- Frontend и E2E: `npm --prefix frontend test` — **26/26 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **108/108 PASS** (включая новый `frontend/e2e/emergency-kit.spec.js` и полную регрессию).

## 3.0 — резервные коды 2FA, двухфакторный сброс TOTP и доработка UX восстановления (PR #89, `pr89-2fa-recovery-ux`), 2026-12-09

Ветка `pr89-2fa-recovery-ux` (PR #89, от актуального `origin/main` `2ae4db7` после PR #88) закрывает потерю второго фактора (TOTP) без снижения криптографической стойкости и устраняет основные UX-барьеры при настройке и восстановлении доступа:

- **8 одноразовых резервных кодов 2FA (`vault.go`, `vault_v2.go`, `app.go`, `v2_totp_recovery.go`):**
  - При включении TOTP (`ConfirmAndEnable2FAWithBackupCodes`) и при ручном перевыпуске (`GenerateTwoFABackupCodes`, требующем текущий мастер-пароль и живой 6-значный код TOTP — резервный код не может выпустить новый комплект) генерируются 8 кодов Crockford Base32 (`XXXX-XXXX`, 40 бит каждый).
  - Внутри зашифрованного `Vault` хранятся только солёные SHA-256 хеши (`TwoFABackupCode{Salt, Hash, Used}`); исходные коды показываются пользователю один раз и очищаются в памяти (`wipeVault`).
  - `Verify2FA` и сброс мастер-пароля (`PrepareRecoveryKeyReset`, `PrepareRecoverySharesReset`, `PrepareAuthRecoveryReset`) принимают либо актуальный TOTP, либо неиспользованный резервный код (с нормализацией регистра, дефисов и похожих символов `O/0`, `I/L/1`, проверкой в постоянном времени и атомарным сжиганием использованного кода на диске).
  - Добавлен несекретный статус `GetTwoFABackupStatus` (`enabled`, `total`, `remaining`).
- **Двухфакторный сброс потерянного TOTP (`v2_totp_recovery.go`):**
  - Добавлены Wails-методы `PrepareTwoFAResetByKey`, `PrepareTwoFAResetByShares`, `PrepareTwoFAResetByAuth`, `ConfirmTwoFAReset`, `CancelTwoFAReset` для заблокированного локального профиля v2 (с сохранением запрета `errDeviceRekey` на активной рабочей копии v3).
  - Сброс TOTP требует **оба фактора**: действующий мастер-пароль и заранее настроенный независимый фактор восстановления (одиночный ключ `PSRK1`, две доли Шамира `PSRS1` или аутентификатор WebAuthn PRF). Один мастер-пароль не способен отключить 2FA.
  - Перезапись выполняется атомарно по одноразовому токену подтверждения через существующую `Session.Encrypt`, сохраняя настроенные слоты `RecoverySlot` и `AuthRecoverySlot` и очищая `TwoFAEnabled`, `TwoFASecret` и старые резервные коды.
- **UX-упрощения восстановления (`app.go`, `v2_recovery_key.go`, `v2_auth_recovery.go`, `App.svelte`, `RecoveryKeyDialog.svelte`, `SecurityView.svelte`, `WindowsHelloPanel.svelte`, `security.js`):**
  - Окно подтверждения операций восстановления (`recoveryChallengeLifetime`) увеличено с 2 до 5 минут.
  - Обновлён таймер автоблокировки (`armIdleTimerLocked()` в Go и периодический `TouchActivity()` keepalive в диалогах настройки восстановления и просмотра резервных кодов 2FA), чтобы 1-минутный idle-таймаут по умолчанию не обрывал мастер на полпути.
  - В `WindowsHelloPanel.svelte` явно разведена роль локального подтверждения действий в открытом хранилище и аварийного восстановления через WebAuthn PRF («Настройки → Ключ восстановления»).
  - На экране ввода 2FA разрешён ввод резервных кодов `XXXX-XXXX` и добавлен переход «Потеряли доступ к 2FA? Сбросить TOTP» (с предварительным выходом из незавершённой сессии); усилено напоминание о повторной настройке ключа восстановления после сброса мастер-пароля.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 . -run 'TestTwoFA|TestTOTP|TestRecovery|TestAuthRecovery|TestV2Recovery|TestWindowsHello|TestMasterPasswordHint'` — PASS (включая 6 новых тестов в `v2_totp_recovery_test.go`: выпуск/отсутствие открытых кодов в JSON/нормализация Crockford/сжигание и ротация, сжигание кода при сбросе пароля через ключ и WebAuthn PRF, двухфакторный сброс TOTP по долям и аутентификатору с сохранением обоих слотов, отмена/истечение/блокировка при активной v3-копии); полный `go test -count=1 ./...` — PASS (все 14 пакетов); `go build -tags "desktop,production"` — OK.
- Frontend и E2E: `npm --prefix frontend test` — **26/26 PASS**; `npm --prefix frontend run build` — OK; Playwright E2E — **106/106 PASS** (включая новые сценарии `frontend/e2e/totp-recovery.spec.js` и полную регрессию `recovery-key.spec.js`, `auth-recovery.spec.js`, `redesign.spec.js`, `hint.spec.js`, `windows-hello.spec.js`).

## 3.0 — интеграция восстановления с аутентификатором WebAuthn PRF (`v2-webauthn-prf-recovery`, Этап 2), 2026-12-08

Ветка `v2-webauthn-prf-recovery` начата от актуального `origin/main` `7d2db41` после прохождения владельцем живого гейта Этапа 1 на физическом Windows 11 Pro `26H2` (`auth-recovery-probe.exe webauthn-prf register/open`: `WEBAUTHN_PRF_REGISTER_OK aaguid=9ddd1817af5a4672a2b93e3dd95000a9 transport=0x10`, `WEBAUTHN_PRF_OPEN_OK bytes=135`).

- **Контейнер `crypto/v2` ревизия `4` (`crypto/v2/auth_recovery.go`, `engine.go`, `recovery_key.go`, `session.go`):**
  - Добавлен версионированный слот `AuthRecoverySlot` (`version: 1`, `method: "webauthn-prf-v1"`, `profileID`, `authenticatorID`, `credentialID`, `label`, `prfSalt`, `salt`, `nonce`, `wrappedDEK`), аутентифицируемый через AEAD AAD как в обёртке DEK (`PasswordSaver/v2/AUTH-RECOVERY-DEK-WRAP\x00...`), так и в payload контейнера (`PasswordSaver/v2/AUTH-RECOVERY-SLOT\x00...`).
  - Обеспечена полная параллельная работа с существующими `PSRK1` и 2-из-3 долями Шамира (`PSRS1`): подключение, замена и удаление аутентификатора не нарушают действующие ключ/доли; обычные сохранения (`Session.Encrypt`) и смена мастер-пароля (`ChangeMasterPassword`) сохраняют слот `authRecovery`; удаление единственного слота аутентификатора ротирует DEK и возвращает контейнер к ревизии `2`.
  - В `Vault` добавлен несекретный `profileID` (`vault.go`), проверяемый после расшифрования контейнера.
- **Go-бэкенд и Wails-биндинги (`v2_auth_recovery.go`, `v2_wails.go`, `v2_recovery.go`):**
  - Добавлены Wails-методы `GetAuthRecoveryStatus`, `RegisterAuthRecovery`, `DisableAuthRecovery`, `PrepareAuthRecoveryReset` (интерактивные вызовы Win32 `webauthn.dll` выполняются без удержания мьютексов; 32-байтный вывод PRF никогда не передаётся в WebView2/JS и затирается в памяти).
  - Регистрация, замена и удаление требуют разблокированного локального хранилища v2, свежего мастер-пароля и действующего кода TOTP (если 2FA включена).
  - На экране входа восстановление идёт по штатному порядку: подтверждение аутентификатора → проверка выбранного файла (`vault.v2.enc` или явного `.bak` с защитой от отката отзыва) → проверка `Vault.ProfileID` → явная проверка TOTP (6-значный код никогда не используется как ключ расшифрования) → новый мастер-пароль → отдельное подтверждение (`ConfirmRecoveryKeyReset` / `ConfirmRecoveryKeyResetWithHint`) и отмена (`CancelRecoveryKeyReset`) без изменения файлов.
  - Активные рабочие копии v3 защищены прежним запретом `errDeviceRekey` на всех шагах.
- **UI и документация (`RecoveryKeyDialog.svelte`, `security.js`, `docs/AUTHENTICATOR_RECOVERY_RESEARCH.md`, `docs/V2_RECOVERY_KEY.md`):**
  - В диалоге «Ключ восстановления» (Настройки) добавлены подключение/замена и отключение аутентификатора с отображением несекретного статуса; в диалоге «Восстановление по ключу» (экран входа) добавлен способ «Восстановить через аутентификатор (Windows Hello / FIDO2)» при сохранении обоих прежних режимов (`PSRS1` и `PSRK1`).

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race -count=1 ./crypto/v2 ./internal/authrecovery ./cmd/auth-recovery-probe` — PASS; `go test -race -count=1 . -run 'TestAuthRecovery|TestRecovery|TestV2Recovery|TestTOTP'` — PASS (покрыты регистрация/перезапуск/восстановление, чужой аутентификатор, сосуществование с `PSRS1`/`PSRK1`, замена и удаление, отмена/отсутствующее устройство/неподдерживаемый PRF/отозванная учётная запись, восстановление старого `.bak` и запрет отката отзыва, явная проверка TOTP и запрет `errDeviceRekey` на активной v3-копии); полный `go test -count=1 ./...` — PASS (все 14 пакетов).
- Frontend и сборка Windows: `npm --prefix frontend test` — 26/26 PASS; `npm --prefix frontend run build` — OK; Playwright E2E — **103/103 PASS** (включая `auth-recovery.spec.js` и полную регрессию `recovery-key.spec.js`); `wails build -platform windows/amd64` + smoke-запуск `build/bin/password-saver.exe` (`WebView2 Environment created successfully`, `SMOKE_ALIVE=True`, SHA-256 `055952fe627541f7fcdafce9986d58d66af500ec78568badc0bda9bf092d2ba1`).

## 3.0 — исследование и прототип восстановления с аутентификатором (`authenticator-recovery-research`), 2026-12-07

Ветка `authenticator-recovery-research` начата от актуального `origin/main` `ddb394e`.

- **Отчёт о совместимости и архитектуре ([AUTHENTICATOR_RECOVERY_RESEARCH.md](AUTHENTICATOR_RECOVERY_RESEARCH.md)):**
  - Проанализированы платформы и типы аутентификаторов: WebAuthn PRF (`hmac-secret`) через Win32 `webauthn.dll` для внешних FIDO2 CTAP2.1 ключей (YubiKey 5 fw ≥ 5.2, Nitrokey 3, Solo2, Token2, Feitian) и для Windows Hello на Windows 11 24H2/25H2/26H2 с обновлениями 2026 года (API v8/v9), Windows TPM 2.0 CNG (`Microsoft Platform Crypto Provider`), API без ключевого материала (`Microsoft Passport KSP`, `UserConsentVerifier`, WebAuthn без PRF) и резервный вариант с Android-компаньоном (Android Keystore `BiometricPrompt.CryptoObject` + `unlockedDeviceRequired`, протокол подтверждения по QR/LAN и анализ потери/кражи телефона).
  - Проверена совместимость с активной v3-копией (`v3_replica_key.go`, `v3_devices.go`): из-за шифрования `workspace.v2.enc` мастер-паролем и обёртки `WrappedKey` на v2-DEK первая версия интеграции ограничена локальным v2 (с сохранением `errDeviceRekey` для v3 до отдельного редизайна иерархии ключей v3).
- **Прототип Этапа 1 (`internal/authrecovery`, `cmd/auth-recovery-probe`):**
  - `wrapper.go`: версионированная обёртка (`passwordsaver-auth-recovery`, v1) с AES-256-GCM AAD привязкой к `profileID`, `method`, `authenticatorID`, `credentialID` и солям; совместимость с `crypto/v2` без хранения мастер-пароля, TOTP или сырого вывода PRF; явный запрет использования 6-значного TOTP в качестве ключевого материала.
  - `webauthn_windows.go` (точный ABI `10.0.26100.0\um\webauthn.h` API v6–v9): неинтерактивная диагностика (`ProbeWebAuthn`), регистрация (`RegisterWebAuthnPRF`, `bEnablePrf=TRUE`, `pPRFGlobalEval`, `UV=REQUIRED`) и проверка (`AssertWebAuthnPRF`, `pHmacSecretSaltValues`, проверка флага UV).
  - `tpm_windows.go` и CLI `cmd/auth-recovery-probe`: межпроцессный прототип на физическом AMD TPM 2.0 (`register` → выход → `open` в новом процессе → `revoke` → отказ), с честной фиксацией ограничений модели угроз (нет аппаратной UV по умолчанию).
- **Фактический статус и гейт Этапа 2:**
  - На физическом Windows 11 Pro `26H2` (`Build 26300`, `webauthn.dll 10.0.26100.9278` API v9, AMD fTPM 2.0 `6.33.0.6`, Windows Hello `08987058-cadc-4b81-b6e1-30de50dcbe96`) подтверждены `API v9`, `UVPA = true`, `extension:prf = true`, отказ `Microsoft Passport KSP` на создание RSA-ключа (`0x80090027`) и полный 4-процессный цикл TPM 2.0 (`TestPhysicalWindowsWebAuthnProbeAndCrossProcessTPMPrototype`).
  - Интеграция Этапа 2 (изменение продуктового контейнера `crypto/v2` и `RecoveryKeyDialog.svelte`) намеренно вынесена в отдельный следующий PR после живого прохождения человеком системного диалога Windows Hello PIN / касания FIDO2 в `cmd/auth-recovery-probe webauthn-prf register/open`.
- **Проверки:** `go vet ./...` — PASS; `go test -race ./internal/authrecovery ./cmd/auth-recovery-probe ./crypto/v2` — PASS; регрессия Шамира, одиночного ключа и TOTP (`go test -race . -run 'TestRecovery|TestV2Recovery|TestTOTP'`) — PASS.

## 3.0 — подсказка к мастер-паролю (`master-password-hint`), 2026-12-07

Ветка `master-password-hint` начата от актуального `origin/main` `b44f387` (после слияния PR #79 и PR #80).

- **Локальный генератор мнемоник и привязанное к профилю хранение (`master_hint.go`, `storage_inventory.go`, `storage_location.go`, `storage_migration.go`, `v2_wails.go`, `app.go`):**
  - Добавлено отдельное действие **«Настроить подсказку к мастер-паролю»** с локальной генерацией нейтральных фраз/образов через `crypto/rand` по выбранной теме (`Природа и пейзаж`, `Путешествия и места`, `Дом и повседневные вещи`, `Книги, музыка и образы`, `Личная ассоциация` или случайная нейтральная фраза) либо вводом собственного текста. Генератор (`GenerateMasterPasswordHint(theme)`) не принимает и не использует мастер-пароль, хеши, длину или статистику пароля.
  - Валидация (`sanitizeMasterHintText`) ограничивает текст до 160 рун обычного текста, отклоняет пустой ввод, управляющие и BiDi-символы, а локальная проверка в памяти (`hintRevealsPassword`) не даёт сохранить на экране входа подсказку, содержащую слова, первые/последние символы, последовательности цифр или фрагменты мастер-пароля.
  - Два явных режима хранения:
    1. **«Сохранить мнемонику отдельно, как личную памятку»** — текст не записывается в `vault.hint.json` (прежний файл удаляется), экран входа остаётся обычным.
    2. **«Показывать нейтральную подсказку на экране входа»** — требует явного подтверждения предупреждения о видимости любому пользователю этого ПК; сохраняет ограниченный JSON (`vault.hint.json`, ≤ 2048 байт, без пароля и его производных) строго в каталоге активного профиля с правами `secureStorageFile`.
  - `vault.hint.json` добавлен в строгий allowlist управляемого каталога, сохраняется при копировании профиля и переносе legacy-профиля (`ConfirmStorageLocationMigration`), изолирован между разными профилями и поддерживается как для v2, так и для старых профилей v1 (и удаляется при `ResetVault`).
  - Редактирование и удаление подсказки доступны из разблокированных настроек с действующей аутентификацией (мастер-пароль + TOTP при включённой 2FA). При смене (`ChangeMasterPasswordWithHint`) и сбросе по ключу восстановления (`ConfirmRecoveryKeyResetWithHint`) пользователю предлагается подтвердить новую подсказку либо удалить прежнюю; отмена и сбой оставляют прежнюю подсказку без изменений.
- **UI и биндинги (`MasterHintDialog.svelte`, `SettingsView.svelte`, `MasterPasswordDialog.svelte`, `RecoveryKeyDialog.svelte`, `App.svelte`, `security.js`, `style.css`):**
  - На экране входа подсказка выводится обычным текстом без HTML-разметки (`{vaultStatus.masterPasswordHint}`); без настройки экран входа не меняется.
  - Сняты скриншоты на синтетическом профиле: [master-hint-login.png](screenshots/master-hint-login.png) и [master-hint-settings.png](screenshots/master-hint-settings.png).

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race . -run TestMasterPasswordHint -count=1 -v` — 5/5 PASS (покрыты темы/генератор, пустой/длинный/управляющие символы/HTML-текст, защита от фрагментов пароля, отсутствие пароля и производных в `vault.hint.json`, оба режима хранения, отмена, редактирование/удаление с паролем и TOTP, смена пароля, сброс по долям восстановления, несколько независимых профилей, копирование профиля, старый профиль v1 и перенос хранилища); полный `go test -count=1 ./...` — PASS (все 13 пакетов).
- Frontend и сборка Windows: `npm --prefix frontend test` — 26/26 PASS; `npm --prefix frontend run build` — OK; Playwright E2E — **101/101 PASS** (включая `hint.spec.js`: обычный экран входа без настройки, оба режима при создании, предупреждение видимости, экранирование HTML без внедрённых узлов DOM, отмена, редактирование, смена пароля и удаление); `wails build -platform windows/amd64` + smoke-запуск `build/bin/password-saver.exe` на изолированном профиле — PASS (SHA-256 `3e46081308ee145d4f68ca8f6f07323f6ef4447f1d54a34542c4b4a370dfe490`).

## 3.0 — режим синхронизации «По локальной сети» (`v3-lan-sync`), 2026-12-07

Ветка `v3-lan-sync` построена поверх экрана выбора способа синхронизации из `v3-sync-transport-modes` (PR #79, базовый `origin/main` `a7b3802`).

- **Пакет встроенного локального транспорта (`internal/lansync`):**
  - `tls.go`: проверка локальных IPv4-адресов (`ValidateLocalIPv4`), постоянный ECDSA P-256 CA (`tls-ca.crt` + `tls-ca.key`) в `v3-workspace/lan-relay/` и автоматический выпуск листового сертификата TLS 1.3 под актуальный локальный IPv4 при каждом запуске (переживает смену DHCP IP без нарушения привязки CA).
  - `discovery.go`: несекретное UDP-обнаружение (`Announcement` ≤ 512 байт: только `v`, `kind`, `deviceName`, `host`, `port`, `mode`, 4-байтный `spaceHint`; без ключей, сертификатов, токенов, записей, кодов и полного `SpaceID`), устойчивое к Windows ICMP `WSAECONNRESET`.
  - `host.go` / `client.go`: встроенный узел `Host` поверх долговечного `syncrelay.Durable` + SQLite, привязанный строго к выбранному локальному IPv4 (`tcp4 <hostIP>:<port>`). Поддержка до 4 одновременных приглашений с неизменяемым TTL 5 минут, короткий код `XXXX-XXXX` + дополнительный QR (`QRInvitation`), 12-значный код сверки (`VerificationCode`), привязывающий ключи и SHA-256 CA, точный повтор забора ответа тем же одобренным устройством в пределах TTL, отклонение чужих устройств (`403`/`ErrUnauthorizedLAN`) и криптографическая проверка подлинности владельца при смене IP (`GET /v1/lan/identity` — Ed25519 challenge-response поверх закреплённого TLS 1.3).
- **Интеграция в Go-бэкенд (`v3_devices_lan.go`, `v3_devices.go`, `v3_devices_storage.go`, `v3_devices_transport.go`, `v3_devices_pairing.go`, `app.go`):**
  - Расширен строгий allowlist `validateDeviceDirectory` под `v3-workspace/lan-relay/` (`relay.sqlite*`, `tls-ca.crt`, `tls-ca.key`).
  - Добавлены Wails-методы: `ListV3LANAddresses`, `StartV3LANHost`, `StopV3LANHost`, `CreateV3LANInvitation`, `GetV3LANInvitationStatus`, `CancelV3LANInvitation`, `ApproveV3LANDevice`, `DiscoverV3LANPeers`, `JoinV3LANByCode`, `SubmitV3LANRequest`, `CompleteV3LANJoin`, `RefreshV3LANPeerAddress`, `DiagnoseV3LAN`.
  - При `Lock`/`Logout` встроенный локальный хост останавливается и закрывает сокет, а незавершённое состояние подключения (`a.lanJoin`) очищается.
  - После перезапуска ПК №1 или смены IP/порта оба устройства сохраняют курсор, `SentSequence` и офлайн-очередь через `replicastore.Store.RebindRelay`, а ПК №2 принимает новый адрес только после криптографической проверки Ed25519-подписи подтверждённого владельца.
- **UI и диагностика (`DevicesView.svelte`, `security.js`, Wails-биндинги, `docs/V3_LAN_SYNC.md`):**
  - В выбор «Как синхронизировать устройства?» добавлен готовый вариант **«По локальной сети»** с однострочным пояснением.
  - Реализовано подключение без камеры (поиск в локальной сети + короткий код + имя предлагаемого ПК как подсказка + код сверки + явное подтверждение) и дополнительный путь по QR-коду, без ручного запуска `private-relay.exe`, ввода IP, токенов и сертификатов.
  - При сетевой изоляции (`client-isolated`, гостевой Wi-Fi / брандмауэр Windows) показывается понятная причина на русском, кнопка **«Повторить проверку»** и явные кнопки перехода на другой доступный режим («Через мой сервер», и «Через сервер PasswordSaver» при его включении) без автоматического переключения.

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race ./internal/lansync . -run 'TestLAN|TestDevicesLAN'` — PASS (покрыты два одновременных приглашения, несекретность UDP-анонса, короткий код и QR-путь, отказ чужому устройству, точный повтор, истечение 5-минутного TTL, двусторонний обмен без ручных реквизитов, остановка хоста при `Logout`, накопление офлайн-очереди на ПК №2, перезапуск ПК №1 на новом порту, отказ поддельному хосту и криптографическая перепривязка `RefreshV3LANPeerAddress` с сохранением курсора и очереди, диагностика изоляции без автопереключения); полный `go test -count=1 ./...` — PASS (все 13 пакетов).
- Frontend и сборка: `npm test` — 26/26 PASS; `npm run build` — OK; Playwright E2E — **98/98 PASS** (`38` в `devices.spec.js`); сборка Windows desktop-бинарника (`go build -tags "desktop,production"`) — OK.
- **Границы проверки:** все сетевые сценарии проверены автоматически на одном физическом ПК Windows 11 Pro (`26H2` build `26300.9550`, loopback/локальный интерфейс); полевая приёмка на двух отдельных физических Windows-ПК в реальном домашнем Wi-Fi и гостевом Wi-Fi с AP Isolation в этой одномашинной сессии не выполнялась.

## 3.0 — выбор способа синхронизации, сервер PasswordSaver и улучшение частного реле (`v3-sync-transport-modes`), 2026-12-07

Ветка `v3-sync-transport-modes` начата от актуального `origin/main` `a7b3802` (после PR #78).

- **Выбор способа синхронизации и статус в «Устройства» (`DevicesView.svelte`, `v3_devices.go`, `v3_devices_transport.go`, `security.js`):**
  - Добавлен выбор **«Как синхронизировать устройства?»** с однострочными пояснениями. Сохранены роли PR #78 («Передать пароли с этого ПК» / «Получить пароли на этот ПК»), подключение и настройка транспорта объединены в единый поток.
  - В обычной сборке без встроенного проверенного HTTPS-адреса активен проверенный режим **«Через мой сервер»**. Режим **«Через сервер PasswordSaver»** включается через `-ldflags "-X main.managedRelayURL=https://..."` (после проверки реального HTTPS-сервера). Вариант «По локальной сети» не добавлен в список до готовности локального режима.
  - Для готового подключения отображаются способ синхронизации, состояние обмена (`ExchangeStatusText`), время последней синхронизации (`LastSyncAt`, переживает перезапуск) и понятная причина последней ошибки (`LastRun.ErrorReason`).
- **Режим «Через сервер PasswordSaver» (`internal/syncrelay/managed.go`, `managed_client.go`, `cmd/managed-relay`, `v3_devices_managed.go`):**
  - Реализовано воспроизводимое развёртывание отдельного HTTPS-сервера `cmd/managed-relay` (TLS 1.3, SQLite `synchronous=FULL`, `journal_mode=DELETE`, таблицы `STRICT`, `-max-spaces 1` для тестового стенда и полная изоляция пространств и владельцев по `space_id` + Ed25519 для многопользовательского режима).
  - Владелец нажимает **«Добавить устройство»** и получает одноразовый код (`XXXX-XXXX-XXXX`, 10 мин) — только для поиска подписанного приглашения. Доверие устанавливается криптографической проверкой подписи (`syncpair`), сверкой отпечатков и явным подтверждением с паролем/TOTP; отдельные bearer-токены выдаются сервером только после подтверждения владельцем и забираются получателем однократно с Ed25519-подписью. Мастер-пароль, TOTP и приватные ключи остаются на устройствах.
- **Режим «Через мой сервер» и переход между способами (`v3_devices_transport.go`, `internal/replicastore/rebind.go`):**
  - Ручные поля URL, токена и CA сгруппированы в **«Дополнительные настройки»**.
  - Добавлена кнопка **«Проверить подключение»** (`ProbeV3RelayConnection`) — явный read-only запрос без отправки записей, различающий неверный адрес (`invalid-url`), недоступный сервер (`unreachable`), ошибку TLS (`tls-error`) и отклонённый доступ (`unauthorized` / `401`).
  - Добавлены **«Выбрать папку реле»** и **«Открыть папку реле»** (`SelectV3RelayFolder` / `OpenV3RelayFolder`) через Go для локально настроенного реле с поддержкой пробелов и кириллицы и валидацией наличия `relay.sqlite` или `tls.crt` (случайные общие папки отклоняются). Для удалённого реле показывается пояснение, что файлы находятся на сервере администратора.
  - Переход между способами (`SwitchV3TransportMode` + `replicastore.Store.RebindRelay`) проверяет доступ на новом реле до изменения SQLite, сохраняет локальные записи, очередь и `SentSequence` (без повторной отправки уже отправленных конвертов) и оставляет прежнюю привязку неизменной при отмене или сбое. Обновлены Wails-биндинги, [V3_MANAGED_RELAY.md](V3_MANAGED_RELAY.md) и [V3_PRIVATE_RELAY.md](V3_PRIVATE_RELAY.md).

### Автоматические проверки

- Go (`CGO_ENABLED=1`, `-race`): `go vet ./...` — PASS; `go test -race ./internal/syncrelay ./cmd/managed-relay ./internal/replicastore` — PASS (покрыты срок приглашения, однократное использование, выдача токена после подтверждения, лимиты, изоляция пространств и владельцев, отзыв, перезапуск процесса и восстановление из офлайн-копии SQLite, `RebindRelay`); `go test -race . -run 'TestDevicesManaged|TestDevicesPrivateProbe|TestDevicesTransportModeSwitch'` — PASS (покрыты сквозной двусторонний обмен без ручного ввода URL/токена/CA, недействительное/просроченное/отменённое приглашение, проба 4 типов ошибок, папка реле с пробелами и кириллицей, переключение режима с откатом и без повторной отправки); полный `go test -count=1 ./...` — PASS (все 13 пакетов).
- Frontend: `npm test` — 26/26 PASS; `npm run build` — OK; полный Playwright E2E — **96/96 PASS** (`36` в `devices.spec.js`, включая скрытие LAN и гейтинг управляемого режима, полный UI-поток управляемого подключения, пробу 4 категорий ошибок, локальную/удалённую папку реле и смену режима с отменой).

### Тестовое развёртывание и реальные устройства

- **Локальное тестовое развёртывание (один ПК Windows 11 Pro `26H2` build `26300.9550`, WebView2 `154.0.4258.53`):** собран и запущен реальный `managed-relay.exe` (`-max-spaces 1`, TLS 1.3, ограниченный ACL) + тестовый Windows Wails EXE со встроенным `-ldflags "-X main.managedRelayURL=... -X main.managedRelayCAPEMBase64=..."`. Два изолированных синтетических профиля в настоящих окнах Wails выполнили подключение по коду без ручного ввода IP, токена и CA и двусторонний ручной обмен (`MANAGED_PAIRING_COMPLETE_ZERO_MANUAL_URL_TOKEN_CA`, `MANAGED_BIDIRECTIONAL_SYNC_VERIFIED`).
- **Реальные два физических ПК в разных сетях:** в этой сессии **не проверялись** (нет второго физического ПК и внешнего публичного HTTPS-хоста). Поэтому в обычной сборке (`managedRelayURL == ""`) сейчас готов и показывается пользователю только режим **«Через мой сервер»**; включение **«Через сервер PasswordSaver»** в обычной сборке выполняется после проверки реального внешнего HTTPS-сервера между двумя физическими устройствами в разных сетях.

## 3.0 — выбор роли и подключение через флешку, 2026-12-07

Ветка `v3-device-pairing-ux` продолжена от актуального `origin/main` `e63dd006fd74bc12e0b98c9bf0817bb0c1923ad5` (после PR #77).

- В «Устройствах» пользователь выбирает передачу или получение; видны только шаги выбранной роли. Выбор и проверенное приглашение сохраняются в зашифрованном профиле v2, фактическое состояние подключения читается из Go. Смена незавершённой роли требует явного подтверждения, а при наличии рабочей копии — пароля/TOTP и штатной отмены. Подключённые устройства используют прежние отключение/отзыв с сохранением записей и очереди.
- Публичное приглашение `passwordsaver-invitation.json` содержит версию, отпечаток и подписанный начальный состав. Go проверяет структуру, версию, подпись и соответствие отпечатка; записей и секретных ключей в приглашении нет. Доверенный исходный файл пользователь берёт на первом ПК. В обычном сценарии ручное копирование 64 символов не требуется; ручной отпечаток оставлен в дополнительных параметрах.
- «Создать и сохранить запрос» и «Подтвердить и сохранить ответ» сначала готовят и сохраняют результат в Go, затем сразу открывают системное сохранение с готовым именем. Закрытое окно оставляет подготовленный результат; повтор и переоткрытие используют те же байты и отпечаток без новой аутентификации. Ответ можно повторно сохранить и после настройки реле/переоткрытия, пока исходное членство действительно; после отзыва экспорт старого ответа запрещён. Безопасная запись запрещает перезапись и запись в активную папку хранилища. Успех сообщается только после записи.
- Общий `action` больше не очищает пароль/TOTP при чтении состояния и выборе файла. Защищённые действия очищают поля сразу после вызова Go. Принятие ответа отличает отмену окна от успеха; повторная проверка сессии после окна не расходует TOTP повторно. Блокировка, смена профиля или отмена роли запрещают позднюю запись файла. Запросы со сроком вне допустимого интервала и с чужим отпечатком отклоняются в Go и получают адресные подсказки в UI.
- После ответа отдельно показан следующий шаг настройки HTTPS-реле. Получатель не получает сообщения об открытом хранилище и перехода к полученным записям до локальной инициализации проверенного снимка. Сетевой обмен требует прежнего отдельного согласия.

### Автоматические проверки

- Windows: `go test ./...` — пройден; целевые интеграционные тесты устройств с `-race` — 12 пройдено. Покрыты приглашение → запрос → ответ, подпись/версия/подмена, просроченный и чужой запрос, повтор точных байтов после отмены и переоткрытия, запрет перезаписи/небезопасного пути, сохранение исходных записей при смене роли, сохранение очереди подключённой копии и отказ поздней записи после блокировки/смены роли.
- Frontend: `npm test` — 26 пройдено; `npm run build` — пройден; полный Playwright — 92 пройдено, включая 32 теста устройств. Проверены обе роли, явная смена, сохранение пароля при чтении/выборе, немедленное окно сохранения, отмена/повтор без нового пароля, ошибки срока/отпечатка и игнорирование позднего результата после блокировки.
- Прежний тест небезопасного пути обновлён под подготовку ответа до выбора папки: запрещённый путь ничего не записывает, одобренный ответ сохраняется для точного повтора. Полный Playwright выполнен после завершения сборки; промежуточный сбой теста первого кадра во время пересборки не включён в успешный итог.

### Нативная проверка Windows и релизная приёмка

- Сборка Wails v2.12.0 / Windows x64 выполнена; фиксированная версия EXE 3.0.0.0. Исходный commit бинарника: `922b98298f6f9d11f0c454e2b051da2d8ae7fd3c`. Финальный `go test ./...` — 760 пройдено в 12 пакетах.
- Новый пакет: `PasswordSaver-3.0.0-rc.1-device-pairing-ux-922b982-Windows-x64.zip`. SHA-256 ZIP: `a9a25a32f5462118c0ee9fb1274f7a568f2234961597a0dcfac156487f408199`; SHA-256 EXE: `d1687c8c005105cd607131678a18bde91ef7e0e4b984450c7d6dbe0525935203`. Архив содержит EXE, README и SHA256SUMS; SHA-256 EXE внутри архива повторно проверен. ZIP передан локальным артефактом в сдаче, стабильный релиз не опубликован.
- Холодный запуск настоящего Windows EXE проверен отдельно в пустом LOCALAPPDATA и в изолированном LOCALAPPDATA с синтетическим существующим v2: оба процесса оставались запущены; все исходные файлы v2 после закрытия имеют прежние SHA-256. Вход, видимое окно и системные диалоги этой проверкой не подтверждались.
- Полный ручной сценарий с системными диалогами и физической флешкой на двух ПК, отдельная чистая установка и обновление существующего v2 пока **не подтверждены пользователем**. Автоматические тесты Go и браузерный bridge не заменяют эту приёмку. До её результатов PR остаётся черновиком, готовность стабильного 3.0 не заявляется.
- Пользователю следует пройти сценарий по надписям приложения без подсказок в чате и отдельно сообщить результаты чистой установки и обновления v2, а также место любого непонятного шага. Физических двух ПК и флешки в этой сессии нет.

## 5 — Windows UI повторного подключения через частное HTTPS-реле (`v3-windows-reconnect-ui`), 2026-12-07

- Ветка `v3-windows-reconnect-ui` начата от актуального `origin/main` (`c5481a9`, после слияния PR #74 `v3-reconnect-durable-relay`, PR #75 и PR #76). Реализован полный пошаговый сценарий повторного подключения в Windows UI с сохранением существующего пути экспорта v2.
- **Go-слой (`internal/syncsession/reconnect_merge.go`, `v3_devices.go`, `v3_devices_reconnect.go`, `v3_devices_reconnect_https.go`, `v3_devices_access.go`):**
  - Добавлена `ReviewReconnectWithSnapshot` и `Advances()`; `DeviceReconnectPreview` и `DeviceReconnectReview` возвращают по-записные различия (`Diffs`) и несекретные варианты конфликта правки и удаления (`Variants`: только ID, статус удаления, название и логин, пароли не покидают Go).
  - При пустой локальной очереди и уже совпавшей точке (`Unsent == 0`, `!Advances()`, `len(Records) == 0`) используется короткий путь (`ShortPath: true`, `Stage: "matching"`): `ReviewV3Reconnect` остаётся read-only, а `ResumeV3Reconnect` подтверждает совпавшую точку и подготавливает сессию без лишнего шага применения слияния.
  - Добавлен `CancelV3Reconnect(sessionID)` (отмена активного HTTP-запроса и очистка буфера точки в Go), сброс устаревших Go-подтверждений при смене поколения (`ErrGeneration` / `ErrReconnectConfirmation` / `ErrSessionChanged`) и `DevicesStatus.LastRun` с фактическим результатом последнего запуска обмена (`Status`, `Sent`, `Received`, `CursorBefore/After`, `QueueBefore/After`, `Summary`).
- **Frontend и Wails-биндинги (`DevicesView.svelte`, `security.js`, `frontend/wailsjs/go/*`):**
  - Заново сгенерированы Wails-биндинги (`wails generate module`: `CancelV3Reconnect`, `DeviceReconnectRecordDiff`, `DeviceExchangeResult`, `ShortPath`, `Diffs`, `LastRun`).
  - На экране «Устройства» добавлены пошаговый индикатор этапов повторного подключения, кнопка «Отменить сверку», отображение ожидающих локальных операций, проверенного курсора, по-записных различий и обоих вариантов конфликта правки и удаления до выбора владельца, короткий путь при пустой очереди, кнопка «Запустить обмен» и строка «Последний запуск обмена».
  - В `friendlyBackendError` добавлены адресные подсказки с указанием шага для повтора при обрыве связи, неверном TLS, истёкшем/отозванном токене (401) и смене поколения; при выходе, блокировке, смене реплики, сессии или поколения ожидающее действие сбрасывается. Обновлены [RELEASE_NOTES_V3_0_RC1.md](RELEASE_NOTES_V3_0_RC1.md), [WINDOWS_3_0_RC1_ACCEPTANCE.md](WINDOWS_3_0_RC1_ACCEPTANCE.md), [V3_RECONNECT_DURABLE_RELAY.md](V3_RECONNECT_DURABLE_RELAY.md) и [V3_PRIVATE_RELAY.md](V3_PRIVATE_RELAY.md).
- **Автотесты (Windows, Go 1.26.4, `CGO_ENABLED=1`, Node 26, системный Chrome):**
  - `go vet ./...`: **OK**; `go test ./...`: **PASS** (все пакеты); `go test -race`: `TestDevicesReconnectFullLifecycleConflictShortPathAndErrors` (живое SQLite-реле, конфликт правки/удаления, перезапуск профиля, короткий путь, `CancelV3Reconnect`, ошибка TLS и восстановление, `LastRun`), `TestDevicesSignedReconnectPreparation` (включая отмену при блокировке), `TestDevicesUIBoundaryLifecycle`, Шамир (`TestRecovery*`), подключение нового устройства и экспорт v2 (`TestExternalBackup*`, `TestExternalImport*`, `TestV3Disconnected*`) — **PASS**.
  - Frontend: `npm test` (**26/26**), `npm run build` (**OK**), Playwright E2E — **79/79 passed** (19 в `devices.spec.js`, включая короткий путь, конфликт правки/удаления, отмену, ошибки TLS/401/обрыв/смена поколения и `LastRun`, плюс `recovery-key.spec.js` и `external-backup.spec.js`).
- **Нативный прогон окна Wails (один Windows 11, dev EXE `build/bin/password-saver.exe`, `SHA-256: E071C940E0FF0E9C480AE903C6D7C66CC470CABC079EEB4EE68C072357E4C833` + живой `private-relay.exe`, изолированный `LOCALAPPDATA`, UIA без Wails bridge):**
  - Пройдены: вход в изолированный профиль → открытие отключённой копии v3 → выбор `checkpoint.cbor` через реальный Windows OpenFileDialog → офлайн-проверка подписи → сверка с живым HTTPS-реле → применение слияния → отдельное согласие на отправку → подготовка сессии (`Запустить обмен` неактивна до opt-in) → opt-in → ручной запуск (`Успешно: отправлено 1, получено до курсора 2, в очереди 0.`) → закрытие и перезапуск `password-saver.exe` → повторное открытие копии (сохранён статус «Обмен настроен», opt-in выключен, в списке паролей присутствуют все 3 записи: Base, Offline и Remote). Два физических Windows в этом этапе не проверялись.

## 5 — решение по H6: обновление параметров KDF при смене мастер-пароля v2, 2026-12-07

- Осознанно сохранён подход Key Wrapping (переупаковка прежнего DEK без перешифрования `Ciphertext`/`Nonce` и без инвалидации существующего recovery-ключа и обёртки реплики).
- В `cryptov2.Engine.ChangeMasterPassword` добавлено неснижающее обновление параметров Argon2id KDF: покомпонентный `max(opened.container.KDF, e.kdf)` с валидацией границ и записью обновлённых `Time`/`MemoryKiB`/`Threads` в `rotated.KDF` до вычисления `makeWrapAAD`. Контейнеры со слабыми параметрами (например, `19 MiB, t=2, p=1`) при смене пароля поднимаются до политики движка (`64 MiB, t=3, p=4`), а более сильные параметры никогда не понижаются.
- Обновлена документация [V2_MASTER_PASSWORD_CHANGE.md](V2_MASTER_PASSWORD_CHANGE.md). Добавлены тесты `TestChangeMasterPasswordUpgradesWeakKDFWithoutDowngradingStronger` (`crypto/v2/engine_test.go`) и `TestChangeMasterPasswordUpgradesKDFParameters` (`v2_password_change_test.go`), пройдены `go vet ./...` и `go test -race -count=1 ./crypto/v2 .`.

## 5 — усиление безопасности и исправление блокеров v3 / reconnect (H1–H5, H7, M8–M10), 2026-12-07

- Ветка `v3-security-reconnect-hardening` начата от актуального `origin/main` (`2cea6c7`, после слияния PR #74). Закрыты критические блокеры H1–H5, H7 и дефекты v3/reconnect M8–M10, выявленные при аудите кандидата `3.0.0-rc.1`. Подробная таблица изменений и инвариантов вынесена в [отчёт об исправлениях](V3_SECURITY_RECONNECT_HARDENING.md).
- **H1 (data race на `EpochKey`/`Checkpoint`):** `syncsession.NewSession` теперь владеет собственными копиями `EpochKey` и `Checkpoint`; добавлен неблокирующий `Session.Close()` со счётчиком активных `RunOnce`/`Disconnect` (`inFlight`), который отменяет контекст и затирает копии ключей после завершения текущего вызова. `d.close()`, `restoreSession()`, `UpdateV3RelayAccess`, `finishRemoval()` и `deviceReconnectNetwork` переведены на `Close()`.
- **H2 (`ConfirmAndEnable2FA`):** в `App` добавлен серверный `pendingTOTP` со сроком действия 5 минут (очищается при блокировке/выходе/успехе). `Generate2FA` и `ConfirmAndEnable2FA` запрещают перезапись уже включённой 2FA; `ConfirmAndEnable2FA` дополнительно проверяет `deviceWorkspaceExistsLocked()` (`errDeviceRekey`), сверяет секрет в constant-time с хранимым на сервере и сбрасывает `totpFailures` только после успешного `updateVault`.
- **H3–H4 (`RevokeV3Device`):** добавлена свежая повторная аутентификация `deviceAuthLocked(password, code)` (обновлены `DevicesView.svelte` и Wails-биндинги `App.js`/`App.d.ts`); при сбое `d.save()` временный `d.config.NextToken` откатывается в `""`; ID устройства нормализуется в нижний регистр hex; fallback на `nextClient.Revoke` выполняется только при `ErrUnauthorized` или `ErrRelayInterrupted` без маскировки HTTP 400/409/503; устранён повторный вызов `ActivateRemoval` и утечка `ExchangeContext`.
- **H5 (`syncrelay.Durable`):** чтение и валидация HTTP-тела (`POST /v1/envelopes`, `POST /v1/revoke`) вынесены за пределы SQLite `IMMEDIATE`-транзакции; предварительная проверка токена сразу освобождает соединение, а повторная проверка внутри транзакции сохраняет атомарность отзыва. `GET /v1/envelopes` валидирует query заранее, читает в `ReadOnly`-транзакции и сериализует JSON после `Rollback()`; для `/v1/revoke` дополнительно проверяется канонический нижний регистр hex (`device`, `transition`, `nextHash`).
- **H7 (подсчёт длины пароля по Unicode-рунам):** `cryptov2.Engine.encrypt`, `Engine.ChangeMasterPassword` (для нового пароля) и `CreateV2Vault` проверяют `utf8.ValidString` и `utf8.RuneCountInString >= 12` (в `App.svelte` — `[...setupMasterPassword].length < 12`), отклоняя 6-символьные кириллические пароли (12 байт UTF-8). `Engine.Decrypt` и `openContainer` сохраняют байтовую проверку `len >= 12`, чтобы ранее созданные legacy-контейнеры можно было открыть и сменить им пароль.
- **M8–M10 (лимиты, защита workspace, reconnect, TLS, clock skew и откаты):** `AcceptV3DeviceAnswer` использует `syncpair.MaxAnswerSize` (`8 MiB + 4 KiB` вместо `2 MiB`); `replicastore.maxStateSize` увеличен до `18 MiB` под base64-кодирование полного `8 MiB` removal checkpoint вместе с `4 MiB` журналом. `SelectExternalV2Import(true)` / `CheckSelectedExternalV2Backup` / `ConfirmExternalV2Import` и `BeginPhoneTransfer` заранее возвращают `errDeviceRekey` при наличии `v3-workspace`; `StorageView` и `SecurityView` скрывают заблокированные v2-действия при активной копии v3, а `friendlyBackendError` маппит ошибки v3/pause/401/2FA. `DisconnectV3Exchange` сбрасывает `d.paused`; `PauseV3Exchange` отменяет `adminCancel` даже при `d.session == nil`; `RelayURL` нормализуется через `client.Origin()` и в `normalizedBindingOrigin`; `UpdateV3RelayAccess` разрешён в состояниях `disconnected` и `removal-pending` (обновление 14-дневного CA/токена без смены origin); `relayClient()` эксклюзивно пинит переданный CA, требует TLS 1.3 и отключает env-прокси; добавлен допуск рассинхрона часов `60s` в `syncpair.ParseRequest` и `qrtransfer.ParseInvitation`; `qrtransfer.NewSession` слушает `net.JoinHostPort(host, "0")` и закрывает `keys`; `SaveV3DeviceRequest`/`IssueV3DeviceAnswer` проверяют `externalBackupPath`; добавлены откаты состояния/каталогов при сбоях `PrepareV3Devices`, `ConfirmV3Devices`, `BeginV3DeviceRequest`, `ConfigureV3Relay` и повторная проверка `Disconnected` в `ExportV3AndReturnLocal`.
- Локально на Windows (Go 1.26.4, `CGO_ENABLED=1`, `-buildvcs=false`) прошли `go vet ./...`, `go build ./...`, `go test -race -count=1 ./...` по всем пакетам (`crypto`, `crypto/v2`, `internal/qrtransfer`, `internal/replicastore`, `internal/syncmerge`, `internal/syncpair`, `internal/syncrelay`, `internal/syncsession`, `internal/syncwire`, `cmd/private-relay`, `.`) и `mobile/mobileapi`. Frontend: `npm test` (`26/26`), `npm run build`, полный прогон Playwright E2E (`75/75` на системном Chrome, включая 3 новых сценария в `devices.spec.js`). Два физических Windows и нативное окно Wails в этом этапе не проверялись.

## 5 — повторное подключение через долговечное HTTPS-реле, 2026-12-07

- Ветка начата от `613a204`, после слияния PR #73. Общий `ReconnectLog` и ограниченный читатель используют локальный `Log` или штатный `Client.Pull`; проверка и SHA-256 упорядоченного префикса едины. Пределы: 64 страницы, 4096 позиций, 4 MiB, конечный курсор из подписанной точки; HTTPS-клиент проверяется против origin текущей привязки.
- Предпросмотр и согласия связывают реплику, поколение, привязку, конкретный источник, курсор и хеш префикса. Сохранены catch-up потерянных подтверждений, предпросмотр/применение слияния и отдельное согласие на исходную очередь из PR #64–68. При пустой очереди штатное подтверждение дополнено необязательным `RelayHash`, чтобы замена порядка обнаруживалась и после переоткрытия. При чисто локальной очереди без новых входящих допускается явная запись только квитанции слияния.
- `NewReconnectHTTPSSession` и `NewReviewedMergeHTTPSSession` повторяют проверку перед прежними транзакциями открытия; `ReconnectID`, обработка неопределённого commit, отключённый/заблокированный старт и порядок исходных конвертов сохранены. Результат чужого источника, устаревшее поколение и отзыв отклоняются.
- На Windows доступны импорт файла → явное «Сверить с HTTPS-реле» → отдельное применение → подтверждение точки или очереди. Чтение разрешено после полной разблокировки без opt-in отправки. POST начинается только после отдельного согласия, нового opt-in и RunOnce. Блокировка, пауза и повторное отключение отменяют запросы; поздние результаты не возвращают доступ.
- [Описание и воспроизводимые HTTPS-сценарии](V3_RECONNECT_DURABLE_RELAY.md) используют настоящий TLS-сервер с SQLite-реле, перезапуск реле/профиля, многостраничный префикс, пустую очередь, потерянное подтверждение и настоящие локальные правки. Негативные проверки покрывают TLS, отзыв токена, обрыв ответа, усечение/подмену истории, другой источник, отмену и устаревшее поколение с сохранением очереди, курсора и поколения при отказе.
- Локально на Windows / Go 1.26.4 / `CGO_ENABLED=1` прошли `go test -race ./internal/syncsession ./internal/syncrelay ./internal/replicastore`, `go test ./...` с итоговым frontend и `go test -race . -run 'TestDevicesSignedReconnectPreparation|TestDevicesUIBoundaryLifecycle' -count=1`. Frontend: `npm test` (25), `npm run build`, `npx playwright test devices.spec.js` (12, системный Chrome). Два физических Windows и нативное окно в этом этапе не проверялись.

## 5 — подписанный файл контрольной точки повторного подключения, 2026-12-07

- От актуального `origin/main` после PR #68 и #72 добавлены `ExportReconnectCheckpoint` и `ImportReconnectCheckpoint`. Переиспользуется канонический снимок `syncwire`; отдельный контейнер v1 связывает подпись устройства с пространством, эпохой, SHA-256 состава, ID отправителя, конечным курсором и SHA-256 точных байтов снимка. Содержимое шифруется ключом отдельного домена от ключа эпохи.
- Экспорт повторяет проверенный префикс журнала и побайтно сравнивает его с полным локальным снимком. При правках сверх курсора требует завершить штатный обмен. Импорт берёт ключ отправителя только из локально закреплённого подписанного состава текущей эпохи и возвращает `ReconnectCheckpoint` и подписанный курсор.
- Windows-команды и экран «Устройства» позволяют сохранить файл с проверкой журнала через GET и офлайн проверить его на отключённом устройстве после переоткрытия профиля. Подготовленный plaintext остаётся в Go и очищается при блокировке. Экспорт/импорт не применяют данные, не записывают согласие и не включают обмен; используется существующий процесс повторного подключения. UI применения/возобновления очереди остаётся отдельной задачей.
- Формат, домены, канонизация, пределы и порядок проверки описаны в [V3_SIGNED_RECONNECT_CHECKPOINT.md](V3_SIGNED_RECONNECT_CHECKPOINT.md). Тесты покрывают два профиля, повтор файлов после переоткрытия, подмены всех подписанных полей, чужой и отозванный ключ, снимок сверх курсора и неизменность SQLite при отказе.
- Локально на Windows с Go 1.26.4 / `CGO_ENABLED=1` прошли `go test -race ./internal/syncpair ./internal/syncwire ./internal/syncsession ./internal/replicastore .` и `go test ./...`; frontend — `npm test` (25), `npm run build`, `npx playwright test devices.spec.js` (9, системный Chrome). Wails-биндинги сгенерированы заново. Два физических Windows-устройства и нативное окно в этом этапе не проверялись.

## Windows 3.0.0-rc.1 — интеграция для приёмки, 2026-12-07

- Экран «Устройства» связан с Go: подготовка/активация отдельной копии, подписанные файлы с независимой сверкой отпечатков, HTTPS-доступ, явные opt-in и RunOnce, очередь, курсор, конфликты, пауза, отключение и отзыв. Ключи и SQLite остаются в Go; биндинги обновлены.
- Список использует открытую рабочую копию, не возвращаясь молча к исходнику. Правки несут показанную причинную версию; решение конфликта связано с поколением. Команды обмена проверяют ID текущей сессии. Блокировка/закрытие отменяют сеть и очищают доступные буферы.
- Подписанные данные проверяются на схему Account и соответствие ID до записи входящего журнала/курсора, включая конверты с отсутствующими зависимостями; ответ подключения проверяется до сохранения принятого состояния.
- После отключения проверенный v2-экспорт позволяет продолжить локально в отдельной копии. Исходный v2 сохраняется как якорь аутентификации, не переписывается; его backup не выдаётся за свежую копию реплики. Смена локальной аутентификации активного workspace блокируется до безопасного выхода/экспорта.
- Добавлен отдельный `cmd/private-relay`: HTTPS, SQL-журнал и токены, транзакционная смена доступа/эпохи с архивом и повтором после потери ответа. Реальные процессы в тесте сохранили данные и отзыв при перезапуске и офлайн-восстановлении.
- Локально прошли Go, race, vet, frontend и Playwright; выполнена нативная сборка. [CI #260](https://github.com/seo79-sec/password-saver/actions/runs/47709777381) прошёл все три job. Canonical ZIP на checkout `a7064fc` и SHA-256 закреплены в [отчёте RC1](WINDOWS_3_0_RC1_ACCEPTANCE.md): на его EXE проверены пароль/TOTP, перенос/отмена/активация/перезапуск копии и Шамир без TOTP с отменой и сбросом. Полный нативный обмен ещё не пройден. [Инструкция реле](V3_PRIVATE_RELAY.md), [release notes](RELEASE_NOTES_V3_0_RC1.md).
- Это не разрешение на стабильный выпуск. Второй физический Windows недоступен; независимое ревью не проведено. [PR #68](https://github.com/seo79-sec/password-saver/pull/68) уже слит; текущий HTTPS-путь применения и возобновления описан в [V3_RECONNECT_DURABLE_RELAY.md](V3_RECONNECT_DURABLE_RELAY.md). Стабильный тег/релиз ожидают отдельного решения владельца после приёмки.

## GOST Lab — оценка провайдера, 2026-12-06

- [Отчёт](V2_KUZNYECHIK_MGM.md) обновляет прежнюю оценку `fe97611`: зафиксированы пять провайдеров, точные версии и лицензии. Проверены оба пути Tarantool, включая экспериментальный CT-шифр.
- Изолированный модуль `assessments/gost` воспроизводит RFC 7801 и оба примера Кузнечика RFC 9058, подмены ciphertext/tag/AAD/nonce, неверный ключ, пустые данные и границы. Локальные и upstream-тесты прошли нативно на Windows amd64 с `-race`; известные ограничения явно отражены в результатах.
- Регистрация GOST заблокирована: секретно-зависимые таблицы у обычных реализаций; у Tarantool с CT-шифром остаётся ветвление MGM по зависящему от ключа аккумулятору. Независимое ревью комбинированного AEAD не подтверждено; GPL/AGPL требуют отдельного решения по распространению.
- Прошли `go test ./...` с собранным frontend, `npm ci`, `npm run build` и Windows-сборка Standard. Путь EXE и SHA-256 записаны в отчёте. Standard сохраняет AES-256-GCM; добавлена проверка отказа для незарегистрированного GOST ID.
- GOST EXE и проверки GOST vault/профилей не заявляются: результат этого этапа — воспроизводимая оценка с конкретными блокерами. Производственные зависимости и криптокод не изменены.

## 2B, PR 1/3 — ключ локальной реплики

- Случайный ключ реплики оборачивается через HKDF-SHA256 от DEK и AES-256-GCM с привязкой к ID и версии обёртки.
- Go-операции требуют полной разблокировки v2, включая TOTP при его наличии.
- Тесты с `-race` прошли. Смена известного пароля сохраняет доступ, ротация DEK делает старую обёртку недействительной.

## 2B, PR 2/3 — пробный перенос и экспорт

- Пробный перенос сверяет записи после повторного открытия SQLite и возвращает ID кандидата и SHA-256 исходного v2.
- Экспорт проверяет повторную разблокировку перед созданием файла v2 с локальным TOTP и существующим recovery-слотом.
- Тесты с `-race` прошли для обеих ревизий v2, дубликатов ID, конфликта версий и повторной попытки после ошибки записи.

## 2B, PR 3/3 — активация и откат на копии

- Тесты активации и отката прошли локально с `-race` и в Windows CI.
- Собранный Wails EXE запустился на изолированном профиле Windows и проработал восемь секунд.
- Релизный EXE 2.5.0 открыл снимок отката с TOTP и показал правку после активации.

## 3, PR 1/3 — CBOR-кодек конверта изменения

- `internal/syncwire` кодирует конверт изменения v1 как детерминированный CBOR-массив `[H, C, S]`. Разбор проверяет лимит 65 792 байта до декодирования, форму, поля и каноничность.
- Фиксированный hex-вектор, round-trip и тесты отказов прошли с `go test -race ./internal/syncwire`.

## 3, PR 2/3 — шифрование и подпись конверта

- `Seal` шифрует нагрузку AES-256-GCM с ключом из HKDF-SHA256 и подписывает заголовок и шифротекст Ed25519. `Open` проверяет пространство, эпоху и подпись доверенного устройства до расшифровки.
- `go test -race ./internal/syncwire` прошёл с независимым вектором, граничными размерами и тестами подмены, включая повторно подписанный заголовок.

## 3, PR 3/3 — приём изменений на реплике в памяти

- Приёмник проверяет конверт, декодирует нагрузку и передаёт изменение в `syncmerge` после проверки цепочки писателя и родителей записи.
- `go test -race ./internal/syncwire ./internal/syncmerge` прошёл. Две тестовые реплики сохранили обе параллельные правки, обработали повтор и отклонили развилку.

## 3, подключение, PR 1/6 — подписанный запрос устройства

- Второе устройство создаёт отдельные ключи Ed25519 и X25519 и подписанный CBOR-запрос на 10 минут. Для сверки возвращается полный SHA-256 файла.
- `go test -race ./internal/syncpair` прошёл с фиксированным вектором и проверками срока действия, подмены ключей, подписи, каноничности и лимита 512 байт.

## 3, подключение, PR 2/6 — подписанный состав пространства

- Пространство создаётся с отдельным управляющим ключом. Добавление второго участника увеличивает ревизию и эпоху и связывает состав с SHA-256 предшественника.
- `go test -race ./internal/syncpair` прошёл с проверками подтверждённого отпечатка, подписи, связи составов, неизменности владельца и уникальности ID и ключей.

## 3, подключение, PR 3/6 — подписанный ответ с ключом и снимком

- Управляющее устройство сверяет отпечаток запроса и подписывает ответ. HPKE шифрует ключ эпохи и снимок до 8 МиБ для X25519-ключа получателя.
- `go test -race ./internal/syncpair` прошёл с проверками обмена, срока, отпечатков, привязки получателя, подмены состава и шифротекста.

## 3, подключение, PR 4/6 — перенос истории в начальном снимке

- Канонический CBOR-снимок хранит принятые операции и последние пары номер/хеш писателей. В новой эпохе нумерация начинается с 1, а прежние операции доступны как родители.
- `go test -race ./internal/syncwire ./internal/syncmerge` прошёл с восстановлением конфликта и удаления, отклонением повреждённого снимка и приёмом первого изменения новой эпохи.

## 3, подключение, PR 5/6 — состояние подключения на копии профиля

- Отдельный версионированный файл сохраняет ID запроса вместе с состоянием подключения. `cryptov2.Engine` шифрует запись, а атомарная замена сверяет SHA-256 предыдущей ревизии.
- `go test -race . -run '^TestV3PairingProfile'` прошёл с повторным открытием, отказом при неверном пароле и смене ревизии и проверкой сбоя перед заменой.

## 3, подключение, PR 6/6 — обмен файлами между копиями профилей

- Две временные копии обмениваются подписанными файлами. Принятие атомарно сохраняет состав, ключ и снимок, точный повтор использует сохранённый результат.
- `go test -race . -run '^TestV3Pairing'` прошёл локально, `go test ./...` прошёл на `windows-latest`. [Windows CI](https://github.com/seo79-sec/password-saver/actions/runs/45687394604/job/139463500253)

## 4, PR 1 — журнал локального тестового реле

- Журнал одного пространства хранит непрозрачные конверты в памяти и выдаёт их по курсору страницами до 64 записей. Точный повтор возвращает прежний курсор даже при заполненной квоте.
- `go test -race ./internal/syncrelay` прошёл с проверками пагинации, отказа по квоте, параллельной отправки и защиты сохранённых байтов.

## 4, PR 2 — HTTPS-обработчик тестового реле

- `POST` и `GET /v1/envelopes` работают по TLS с Bearer-токеном. Обработчик сверяет SHA-256 токена, ограничивает размер записи и выдаёт страницы с курсором `next`.
- `go test -race ./internal/syncrelay` прошёл с повторной отправкой, пагинацией и проверкой, что отклонённые запросы оставляют журнал без изменений.

## 4, PR 3 — HTTPS-клиент тестового реле

- `Push` и `Pull` используют TLS с проверкой сертификата и Bearer-токен. Клиент ограничивает ответ до разбора JSON, проверяет курсоры и возвращает отдельную ошибку при `507`.
- `go test -race ./internal/syncrelay` прошёл с проверками двух страниц, недоверенного сертификата, неверного `next`, слишком большого ответа и запрета редиректа.

## 4, PR 4 — подписанный конверт локальной правки

- `SealOperation` проверяет локальную операцию, использует переданные номер и хеш предшественника и возвращает подписанные байты конверта с их SHA-256.
- `go test -race ./internal/syncwire` прошёл. `Receiver` принял правку и удаление с родителем, а `SealOperation` отклонил дубли, превышение лимита родителей и данные в удалении.

## 4, PR 5 — восстановление реплики из снимка и журнала

- `Replay` восстанавливает подтверждённый снимок и повторно подаёт ожидающие конверты после принятия изменений. Лимит ожидания составляет 64 конверта и 256 КиБ.
- `go test -race ./internal/syncwire` прошёл с доставкой потомка раньше родителя, повторным открытием и отказами при развилке и превышении квоты.

## 4, PR 6 — журнал и прогресс обмена в SQLite-реплике

- Журнал до 4 096 конвертов и 4 МиБ, метаданные локальных команд и курсоры сохраняются вместе в зашифрованном BLOB с проверкой поколения. Снимок восстанавливается из подтверждённого checkpoint и журнала.
- `go test -race ./internal/replicastore -run 'TestExchange'` прошёл с чтением старой реплики, повторным открытием секции и проверками устаревшего поколения и сбоя перед commit.

## 4, PR 7 — атомарная постановка локальной правки в очередь

- `QueueLocal` фиксирует правку, подписанные байты и ID команды одной транзакцией. Точный повтор возвращает сохранённый конверт, а после неопределённого commit результат сверяется по ID.
- `go test -race ./internal/syncsession -run '^TestQueueLocal'` прошёл с офлайн-правкой, повторным открытием и сбоем сразу после commit.

## 4, PR 8 — атомарный приём страницы конвертов

- `AcceptPage` сохраняет новые конверты и курсор чтения одним commit. Точные повторы и собственное эхо продвигают курсор без второй записи в журнале.
- `go test -race ./internal/syncsession -run '^TestAcceptPage'` прошёл. Ожидание переживает повторное открытие, а неверная подпись, развилка и превышение квоты оставляют поколение и курсор прежними.

## 4, PR 9 — явный запуск обмена

- `RunOnce` отправляет старейший неподтверждённый конверт и читает одну страницу. После потери ответа повторяются те же байты, а при 507 очередь сохраняется и приём продолжается.
- `go test -race ./internal/syncsession` прошёл. Без включения обмена и полной разблокировки запросов нет. Блокировка отменяет запрос, а поздний ответ не меняет прогресс.

## 4, PR 10 — обмен двух временных реплик через HTTPS

- Две SQLite-реплики после офлайн-правок и повторного открытия сошлись на обеих версиях записи. Повтор после потери ответа не добавил второй конверт в журнал. Обе реплики дошли до курсора 2 и подтвердили отправки.
- `go test -race . -run '^TestV3RelayExchange'` прошёл локально. Штатный `go test ./...` прошёл на `windows-latest`. [Windows CI](https://github.com/seo79-sec/password-saver/actions/runs/45902998158/job/140193013239)

## 5, PR 1 — подписанный отзыв второго устройства

- `RemoveMember` сохраняет пространство, владельца и его ключи и увеличивает ревизию и эпоху на единицу. `VerifyRemoval` сверяет переход с ранее закреплённым составом по SHA-256 его точных подписанных байтов.
- `go test -race ./internal/syncpair` прошёл с проверками повторного удаления, подмены владельца и его ключей, неверного хеша, скачка и переполнения счётчиков.

## 5, PR 2 — зашифрованный снимок после отзыва

- `SealRemovalCheckpoint` проверяет переход и снимок, генерирует независимый ключ эпохи и подписывает зашифрованный конверт. `OpenRemovalCheckpoint` сверяет привязку к пространству, ревизии, эпохе и точным байтам нового состава и восстанавливает приёмник с писателями из этого состава.
- `go test -race ./internal/syncpair ./internal/syncwire` прошёл с восстановлением конфликта правки и удаления, приёмом операции владельца с номером 1 и проверками отказов. Полный `go test ./...` с собранным фронтендом прошёл локально на Windows.

## 5, PR 3 — пакет ключа после отзыва

- `SealRemovalKeyPackage` проверяет переход и ключ зашифрованного снимка, затем шифрует ключ эпохи через HPKE для оставшегося владельца. Подпись управляющего ключа связывает получателя, новый состав, эпоху и точные байты зашифрованного снимка.
- `go test -race ./internal/syncpair ./internal/syncwire` прошёл с восстановлением checkpoint у владельца и проверками отзыва, подмены состава, эпохи и снимка, повтора в другом переходе и повреждения пакета.

## 5, PR 4 — отзыв токена устройства на тестовом реле

- `NewDeviceHandler` принимает отдельный Bearer-токен каждого устройства. Локальный `DeviceAccess.Revoke` синхронизируется с проверкой токена перед обращением к журналу.
- `go test -race ./internal/syncrelay` прошёл. После отзыва владелец продолжает обмен, задержанный POST получает `401` и оставляет курсор прежним, а уже полученная страница может быть отправлена.

## 5, PR 5 — подготовка перехода эпохи после отзыва

- `PrepareRemoval` сверяет подписанный состав с привязкой SQLite и готовит новый состав, зашифрованный снимок и HPKE-пакет ключа вместе с прочитанным поколением. `ReplayCheckpoint` формирует снимок после разрешения доступных зависимостей.
- `go test -race ./internal/syncwire ./internal/syncsession` прошёл. Владелец восстановил конфликт правки и удаления. Неверный состав, ожидающая зависимость и неотправленная операция отклонены с сохранением поколения, курсора и журнала.

## 5, PR 6 — локальная фиксация перехода эпохи

- `Store.StageRemoval` сверяет привязку и поколение, проверяет подписанный состав, зашифрованный снимок и HPKE-пакет и сохраняет их в одной транзакции. `ReadExchange` возвращает переход после переоткрытия, а `CommitExchange` отклоняет запись старой эпохи.
- `go test -race ./internal/replicastore ./internal/syncsession` прошёл с проверками подмены артефактов, устаревшего поколения, другого кандидата, лимита состояния и сбоев до и после commit. Точный повтор сохранил поколение, журнал и курсор.

## 5, PR 7 — проверка снимка перед активацией эпохи

- `PrepareRemovalActivation` читает закреплённый переход, проверяет пакет ключа и побайтно сверяет расшифрованный снимок с повтором замороженного журнала. Функция возвращает проверенный состав, снимок и ключ вместе с поколением после фиксации.
- `go test -race ./internal/syncpair ./internal/syncsession` прошёл. После переоткрытия снимок восстановил конфликт правки и удаления. Корректно подписанный более ранний снимок отклонён с сохранением поколения, журнала и закреплённого перехода.

## 5, PR 8 — локальная активация новой эпохи

- `ActivateRemoval` заменяет привязку и начинает пустой журнал новой эпохи одним commit. Закреплённые артефакты позволяют восстановить контекст после переоткрытия. `RunOnce` приостанавливает обмен до подключения реле.
- `go test -race ./internal/replicastore ./internal/syncsession` прошёл с проверками сбоев до и после commit, отклонения старой привязки и подменённого перехода. После переоткрытия конфликт правки и удаления восстановился, первая операция получила номер 1, а точный повтор сохранил новые локальные правки.

## 5, PR 9 — смена журнала тестового реле после отзыва

- `RotateForRemoval` закрывает старый обработчик и создаёт отдельный пустой журнал с прежними квотами и токеном владельца. Точный повтор возвращает ту же пару доступа и журнала.
- `go test -race ./internal/syncrelay` прошёл. Задержанный POST получил `401`, старый журнал и курсор сохранились, а первая запись в новом журнале получила курсор 1. Конкурирующий переход отклонён.

## 5, PR 10 — возобновление обмена через тестовое реле после отзыва

- `NewRemovalSession` подключает реле только после проверки сохранённого перехода и запускает заблокированную сессию с выключенным обменом. `RunOnce` сверяет ID перехода с текущей записью SQLite.
- `go test -race ./internal/syncsession ./internal/syncrelay` прошёл. После переоткрытия первая операция новой эпохи получила курсор 1 через HTTPS, отозванный токен получил `401`, а повтор после ошибки подключения сохранил журнал и курсор.

## 5, PR 11 — пауза сетевой сессии

- `Session.SetPaused` удерживает очередь в памяти сессии независимо от opt-in и разблокировки. Пауза отменяет текущий запуск, а снятие паузы требует явного вызова `RunOnce`.
- `go test -race ./internal/syncsession` прошёл. Поздние ответы `Push` и `Pull` сохранили журнал, подтверждение отправки и курсор. Явный повтор отправил тот же конверт и получил исходный курсор записи.

## 5, PR 12 — долговечная фиксация отключения обмена

- `DisconnectExchange` фиксирует отключение по привязке и поколению. Реплика остаётся доступной для чтения, а запись обмена, переход эпохи и новый `RunOnce` возвращают `ErrExchangeDisconnected`.
- `go test -race ./internal/replicastore ./internal/syncsession` прошёл. После переоткрытия сохранены конфликтующие версии, неподтверждённый конверт, подтверждение отправки и курсор. Повтор после неопределённого результата commit сохранил поколение.

## 5, PR 13 — завершение сессии при отключении обмена

- `Session.Disconnect` закрывает сессию и отменяет активный запрос до записи в SQLite. При ошибке записи повтор читает текущее поколение и завершает отключение.
- `go test -race ./internal/syncsession ./internal/replicastore` прошёл. Поздние ответы `Push` и `Pull` сохранили снимок, очередь и курсор. После переоткрытия сетевых запросов нет, а повтор после commit сохраняет поколение.

## 5, PR 14 — экспорт v2 отключённой реплики

- Экспорт через `withV3Copy` проверяет пароль и локальный TOTP и берёт локальный снимок отключённой реплики. Контейнер сохраняет recovery-слот, проходит повторную расшифровку и записывается без перезаписи.
- Целевые тесты с `-race` прошли. Неотправленная правка открылась в v2. Неверные данные разблокировки, активный обмен и конфликт отклонены. Поколение, очередь, курсор и маркер активации сохранились, запросов к реле не было.

## 5, PR 15 — локальная сверка перед повторным подключением

- `InspectReconnect` проверяет привязку, хеш и структуру контрольного снимка. Сверка возвращает поколение, числа неподтверждённых операций и входящих конвертов с неразрешёнными зависимостями, а также результат сравнения.
- `go test -race ./internal/syncsession` прошёл. Совпадение, расхождение и ожидание зависимостей различаются. Подмена снимка отклоняется, а поколение, флаг отключения, очередь и курсор сохраняются. Запросов к реле нет.

## 5, PR 16 — подтверждение сверки владельцем

- `ConfirmReconnect` повторяет сверку и атомарно сохраняет поколение и хеш совпавшей контрольной точки. Подтверждение отклоняется при расхождении, устаревшем поколении, другом хеше или наличии ожидающих изменений.
- `go test -race ./internal/syncsession ./internal/replicastore` прошёл. После переоткрытия точный повтор сохранил поколение, снимок, журнал и курсор. `RunOnce` по-прежнему возвращает `ErrExchangeDisconnected`.

## 5, PR 17 — проверка журнала реле перед повторным подключением

- `VerifyReconnectRelayLog` проверяет сохранённое подтверждение и сверяет точные байты журнала реле до локального курсора. Результат привязан к журналу, привязке, поколению, курсору и подтверждению.
- `go test -race ./internal/syncsession` прошёл. Проверены несколько страниц, нулевой курсор, укороченный журнал, разрыв позиций и неизвестный конверт. Состояние SQLite сохранилось, сетевых запросов не было.

## 5, PR 18 — локальная сессия после повторного подключения

- `NewReconnectSession` связывает проверку с репликой и журналом, создаёт транспорт и атомарно расходует подтверждение. Сессия начинает обмен только после явного включения и полной разблокировки.
- `go test -race ./internal/syncsession ./internal/replicastore` прошёл. Первый HTTPS-запрос продолжил чтение с сохранённого курсора. Проверены сбои записи, неопределённый commit, переоткрытие SQLite и повтор отключения старой сессии.

## 5, PR 19 — просмотр расхождений перед повторным подключением

- `PreviewReconnectDiff` за одно чтение сверяет контрольную точку и возвращает упорядоченные ID отличающихся записей, стороны расхождения и счётчики версий и удалений. При ожидающих зависимостях сверка откладывается.
- `go test -race ./internal/syncsession` прошёл. Проверены конфликт правки и удаления, совпавшие снимки с разными контрольными точками и отказы при подмене. Подтверждение, журнал и курсор сохранились. Запросов к реле не было.

## 5, PR 20 — применение недостающих записей перед повторным подключением

- `ReconcileReconnect` проверяет журнал локального тестового реле и воспроизводит недостающие записи до указанного курсора. При точном совпадении контрольной точки SQLite фиксирует журнал и курсор одной транзакцией. Для запуска обмена требуется новое подтверждение владельца.
- `go test -race ./internal/syncsession ./internal/replicastore` прошёл. Проверены несколько страниц, повтор уже учтённого конверта, отказы при расхождении и необработанных операциях, прерывание до commit и повтор после неопределённого результата commit.

## 5, PR 21 — восстановление потерянных подтверждений отправки

- `ReconcileReconnect` восстанавливает подтверждения локальных отправок, если до выбранного курсора включительно найдены точные байты каждого конверта из очереди и воспроизведённая история совпадает с проверенной контрольной точкой. SQLite фиксирует подтверждения вместе с курсором и входящими записями.
- Покрыты конверты по обе стороны сохранённого курсора, отказ при неполной очереди на реле и повтор после неопределённого commit. После новой сессии обмен продолжает чтение с проверенного курсора.

## 5, PR 22 — предпросмотр слияния перед повторным подключением

- `PreviewReconnectMerge` сверяет историю локального тестового реле до выбранного курсора с проверенной контрольной точкой второго устройства. Предпросмотр показывает оставшиеся локальные отправки и число версий и удалений изменившихся записей.
- Тесты покрывают параллельные правки, конфликт с удалением, точные повторы, усечённый журнал и неразрешённые зависимости. Снимок, очередь, подтверждения отправки, курсор и поколение сохраняются. Запросов к реле нет.

## 5, PR 23 — применение проверенного слияния

- `ApplyReconnectMerge` повторно проверяет историю реле и хеш итоговой контрольной точки из подтверждённого предпросмотра. SQLite фиксирует входящие конверты, курсор и непрерывный ряд подтверждённых локальных отправок. Реплика остаётся отключённой.
- Тесты покрывают сохранение параллельных версий, конфликт с удалением, неизменность локальных команд, отказы при подмене истории и точный повтор после неопределённого commit. Сетевых запросов нет.

## 5, PR 24 — отдельное согласие на отправку после проверенного слияния

- `PrepareReconnectSend` читает актуальную реплику и показывает число оставшихся локальных операций. Отдельное `ReconnectSendConfirmation` связывает ID реплики, поколение, привязку, курсор, сохранённую квитанцию и SHA-256 номеров Sequence и точных исходных конвертов в порядке отправки.
- Перед возобновлением проверяются точный упорядоченный префикс локального журнала реле до курсора квитанции (`RelayHash`) и повтор текущего журнала реплики (`MergeHash`), включая зависимости, подтверждённую эпоху и закреплённого писателя `ActivatedRemoval`. Незавершённый отзыв запрещает переход.
- `NewReviewedMergeSession` использует общий жизненный цикл с `NewReconnectSession`: транспорт создаётся до транзакции; SQLite повторно проверяет состояние, расходует квитанцию и устанавливает новый `ReconnectID`. При неопределённом commit принимается только собственный ID. Новая сессия заблокирована, обмен выключен; первый Push/Pull требует полной разблокировки, opt-in и явного `RunOnce`.
- Тесты покрывают переоткрытие SQLite после применения слияния, два исходных конверта в порядке Sequence, первый Pull с курсора слияния, чужую реплику, устаревшее поколение, изменившуюся очередь, усечённый/подменённый/переставленный префикс, повтор согласия, незавершённый отзыв и неразрешённые зависимости. Отдельно проверены сбои до/после commit, конкурирующий ID, старый `RunOnce` и повтор старого `Disconnect`.
- Локально на Windows прошли `go test -race ./internal/syncsession ./internal/replicastore` (CGO_ENABLED=1), `npm ci`, `npm run build` в frontend и `go test ./...` с собранным frontend. Подключение интерфейса Windows остаётся отдельным PR.

## Восстановление v2 — три доли, порог 2 из 3

- В Settings новый recovery key выдаётся тремя пронумерованными долями. `CreateRecoveryKeyShares` использует прежнюю свежую аутентификацию паролем и TOTP; подготовка и проверка всех пар завершаются до файловой замены, показ — только после успешной записи. Сбой генерации сохраняет прежний recovery slot.
- `PSRS1-` — версионированная строка из 78 ASCII-символов: ID комплекта, номер, библиотечная доля и 32-битная контрольная сумма SHA-256. До сборки проверяются длина, версия, каноничность, checksum, принадлежность одному комплекту и различие долей. Подлинность собранного секрета проверяет прежний AEAD recovery slot.
- Библиотека `github.com/hashicorp/vault/shamir`, модуль закреплён на `v1.14.0` (MPL-2.0, лицензия сохранена в docs/licenses). Используется только пакет Шамира со стандартными зависимостями; формат контейнера v2 и одиночные recovery key совместимы. Обновлены Go/Wails-биндинги и модели.
- `PrepareRecoverySharesReset` передаёт собранный ключ штатной подготовке; Confirm/Cancel, TOTP, правила `.bak`, конкурентные ревизии и расходование ключа сохраняются. Поля и доступные буферы очищаются, поздние ответы закрытого диалога отбрасываются; доли и ключ не сохраняются в истории UI.
- Прошли `go test ./...`, `go test -race ./crypto/v2 . -run 'TestRecovery'`, `npm test` (25), `npm run build`, `npx playwright test recovery-key.spec.js` (5). Проверены все пары, неверный ввод и ключ, TOTP, отказ генерации с сохранением старого комплекта, замена, расходование, отмена/повтор, изменение файлов между Prepare/Confirm и восстановление `.bak`; прежние одиночные ключи покрыты существующими тестами.
- Реальное окно Windows/Wails/WebView2: в отдельном временном профиле с синтетической записью прошли выпуск, однократный показ, сброс по долям №1 и №3 с отдельным подтверждением, отказ старому паролю и вход новым с сохранением записи. Нативный прогон был без TOTP; TOTP проверен автоматическими тестами. SHA-256 проверенного EXE и подробности записаны в docs/V2_RECOVERY_KEY.md.

## Android — демонстрация одноразового переноса снимка по QR

- Отдельный `mobile/android` использует нативную Activity/камеру и `gomobile bind`; Windows сохраняет Wails v2.12.0. Перед экраном переноса собран и запущен минимальный APK на Samsung SM-S938B (Android 17/API 37, arm64-v8a): получены кадры камеры и успешный настоящий syncpair request/HPKE answer через JNI. Исправлено 16-КБ выравнивание Go-библиотеки.
- «Устройства» → «Передать на телефон» доступно только после полной разблокировки v2. Одноразовый QR содержит версию, ID, HTTPS-адрес, срок, controller fingerprint и pin сертификата. В нём нет записей или секретных ключей. Windows показывает отдельный SHA-256 отпечаток каждого телефона и выдаёт зашифрованный снимок только после явного выбора владельца.
- `internal/qrtransfer` переиспользует существующий подписанный syncpair request/answer. HTTPS проверяет pin, имя, срок и назначение сертификата. Ограничены адрес, путь, тело и время. Один request fingerprint расходует приглашение; тот же получатель может повторить получение точных байтов ответа после обрыва. Второму ключу ответ не выдаётся. Блокировка, закрытие экрана и TTL закрывают сеанс.
- Android проверяет ответ и checkpoint до публикации копии. Внутренний AtomicFile хранит ciphertext и DEK, обёрнутый Android Keystore; приватные ключи подключения не переживают фон/перезапуск. В фоне список скрывается и незавершённая сеть отменяется. Прототип показывает только ID, названия и логины, без редактирования и двустороннего обмена.
- Реально пройден LAN-сценарий Windows → камера Samsung → подтверждение Windows → две синтетические записи с совпадающими исходными ID. Проверены фон, повторное открытие, полный перезапуск и отказ при повреждённом сохранённом ciphertext. Конкуренция двух получателей и негативные TLS/сеть/срок/размер/подмена покрыты Go-тестами с независимыми ключами; второго физического телефона не было.
- Исходники, закреплённые версии инструментов, сборка APK, opt-in фикстура и сценарий демонстрации: [mobile/README.md](../mobile/README.md). Постоянное членство v3 и рабочие файлы хранилища при переносе не изменяются.
- Итоговые проверки прошли: `go test ./...`; `go test -race ./internal/qrtransfer ./internal/syncpair`; `go test -race ./...` из mobile; проверки API полной разблокировки и отмены; `npm test` (25), `npm run build`; Playwright phone-transfer + redesign (16), повтор phone-transfer (2); сборка Wails v2 Windows и APK arm64, `zipalign -P 16`. APK, абсолютный путь и SHA-256 приведены в mobile/README.md.
