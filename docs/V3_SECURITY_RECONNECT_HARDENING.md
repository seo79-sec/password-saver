# Отчёт об исправлении блокеров безопасности и v3 reconnect (`H1–H5`, `H7`, `M8–M10`)

**Дата:** 2026-12-07  
**База:** `origin/main` (`2cea6c7`, после PR #74)  
**Ветка:** `v3-security-reconnect-hardening`

Документ фиксирует исправления критических блокеров и дефектов синхронизации v3 / повторного подключения, выявленных при аудите кандидата `PasswordSaver Standard 3.0.0-rc.1`.

## 1. Сводка исправлений

| ID | Область | Что исправлено | Основные файлы |
| --- | --- | --- | --- |
| **H1** | `syncsession` / concurrency | `NewSession` клонирует `EpochKey` и `Checkpoint`. Добавлен неблокирующий `Session.Close()` со счётчиком активных `RunOnce`/`Disconnect` (`inFlight`): контекст отменяется сразу, а копии ключей затираются после выхода последнего активного вызова. Исключена гонка памяти с `d.close()` и `recoverRemoval()`. | `internal/syncsession/run.go`, `v3_devices.go`, `v3_devices_access.go`, `v3_devices_reconnect_https.go`, `v3_devices_removal.go` |
| **H2** | Auth / 2FA | `Generate2FA` сохраняет серверный `pendingTOTP` (TTL 5 мин) и отклоняет вызов, если 2FA уже включена. `ConfirmAndEnable2FA` проверяет `deviceWorkspaceExistsLocked()` (`errDeviceRekey`), отклоняет перезапись уже включённой 2FA, сверяет секрет через constant-time `challengeValid` с серверным `pendingTOTP`, проверяет TOTP по серверному секрету и сбрасывает `totpFailures` только после успешного `updateVault`. | `app.go` |
| **H3** | v3 / Auth | `RevokeV3Device` переведён на свежую повторную аутентификацию `deviceAuthLocked(password, code)` (сигнатура `(sessionID, password, code, id)`). Обновлены форма `DevicesView.svelte` и Wails-биндинги `App.js` / `App.d.ts`. | `v3_devices_removal.go`, `frontend/src/components/DevicesView.svelte`, `frontend/wailsjs/go/main/App.js`, `App.d.ts` |
| **H4** | v3 / Reliability | При сбое `d.save()` в `RevokeV3Device` временный `d.config.NextToken` откатывается в `""`, исключая ротацию токена на реле на несохранённое значение при повторе. Устранён двойной вызов `ActivateRemoval` и очищены буферы активированного `ExchangeContext`. | `v3_devices_removal.go` |
| **H5** | Private relay / DoS | В `syncrelay.Durable.ServeHTTP` чтение и разбор HTTP-тела (`POST /v1/envelopes`, `POST /v1/revoke`) вынесены за пределы SQLite `IMMEDIATE`-транзакции. Быстрый pre-check токена освобождает единственное соединение до `io.ReadAll`, а повторная проверка токена внутри транзакции сохраняет атомарность отзыва. `GET /v1/envelopes` валидирует параметры до БД, читает в `ReadOnly`-транзакции и кодирует JSON после `Rollback()`. | `internal/syncrelay/durable.go` |
| **H7** | Crypto / Validation | Минимальная длина нового мастер-пароля проверяется по валидным Unicode-рунам (`utf8.ValidString && utf8.RuneCountInString >= 12`) в `Engine.encrypt`, `Engine.ChangeMasterPassword` и `CreateV2Vault`, а во фронтенде — через `[...setupMasterPassword].length < 12`. `Engine.Decrypt` и `openContainer` сохраняют байтовую проверку `len >= 12` для обратной совместимости со старыми контейнерами. | `crypto/v2/engine.go`, `v2_setup.go`, `frontend/src/App.svelte` |
| **M8** | v3 / Лимиты | `AcceptV3DeviceAnswer` использует экспортированный `syncpair.MaxAnswerSize` (`8 MiB + 4 KiB` вместо `2 MiB`). `replicastore.maxStateSize` увеличен с `10 MiB` до `18 MiB`, чтобы при `StageRemoval` полный `8 MiB` чекпоинт и `4 MiB` журнал помещались в JSON с base64-расширением. | `internal/syncpair/answer.go`, `v3_devices_pairing.go`, `internal/replicastore/state.go` |
| **M9** | v3 / Workspace guards & UX | Ранний отказ `errDeviceRekey` добавлен в `SelectExternalV2Import(true)`, `CheckSelectedExternalV2Backup` (в режиме импорта), `ConfirmExternalV2Import` и `BeginPhoneTransfer` (для открытого и закрытого `v3-workspace`). `StorageView` скрывает экспорт/импорт v2 (оставляя read-only проверку копии), `SecurityView` скрывает настройку локального TOTP при `workspaceActive`; `friendlyBackendError` маппит `errDeviceRekey`, паузу, `relay unauthorized` и ошибки настройки 2FA. | `external_import.go`, `v3_phone_transfer.go`, `frontend/src/components/StorageView.svelte`, `SecurityView.svelte`, `frontend/src/App.svelte`, `frontend/src/security.js` |
| **M10** | v3 / Reconnect, TLS, Pairing, QR | • `DisconnectV3Exchange` сбрасывает `d.paused`.<br>• `PauseV3Exchange` отменяет `d.adminCancel` даже при `d.session == nil` (после переоткрытия отключённой копии) без залипания `d.paused`.<br>• `ConfigureV3Relay` нормализует `RelayURL` через `client.Origin()`; `reconnectSource` дополнительно нормализует сохранённые схемы в `normalizedBindingOrigin`.<br>• `UpdateV3RelayAccess` разрешён в состояниях `disconnected` и `removal-pending` (сброс кэшированного review-клиента без смены origin и без сетевого зондирования); секция доступна в `DevicesView`.<br>• `relayClient()` при наличии `CAPEM` пинит **исключительно** указанный CA (без `SystemCertPool`), требует `TLS 1.3` и задаёт `Proxy: nil`.<br>• В `RevokeV3Device` ID устройства нормализуется в lowercase hex; повтор через `nextClient` выполняется только при `ErrUnauthorized` или `ErrRelayInterrupted` (с сохранением исходной транспортной ошибки и без маскировки HTTP 409/400/503). В `Durable` `/v1/revoke` проверяет lowercase hex для `device` и `transition`.<br>• Допуск рассинхрона часов `60s` для `IssuedAt` в `syncpair.ParseRequest` и `MaxClockSkew = 1m` в `qrtransfer.ParseInvitation` (строгий срок жизни и строгая проверка истечения сохранены).<br>• `qrtransfer.NewSession` слушает `net.JoinHostPort(host, "0")` вместо `0.0.0.0:0` и вызывает `keys.Close()` на всех путях ошибок, в `Approve` и `Close`.<br>• `SaveV3DeviceRequest` и `IssueV3DeviceAnswer` проверяют `externalBackupPath` (в `IssueV3DeviceAnswer` — до изменения `pairing`/membership).<br>• Добавлены откаты/очистки при ошибках в `PrepareV3Devices`, `ConfirmV3Devices`, `BeginV3DeviceRequest`, `ConfigureV3Relay` (включая `exchange.sqlite` и неизменность `d.config`), а также повторная проверка `Disconnected` в `ExportV3AndReturnLocal`. Удалена дублирующая `bytesEqual`. | `v3_devices.go`, `v3_devices_access.go`, `v3_devices_pairing.go`, `v3_devices_removal.go`, `internal/syncrelay/client.go`, `internal/syncrelay/durable.go`, `internal/syncsession/reconnect_source.go`, `internal/syncpair/request.go`, `internal/qrtransfer/invitation.go`, `internal/qrtransfer/session.go`, `frontend/src/components/DevicesView.svelte` |

## 2. Добавленные и обновлённые тесты

- `security_hardening_test.go`:
  - `TestConfirmAndEnable2FAHardening` (**H2**)
  - `TestCreateV2VaultRejectsShortMultiBytePassword` (**H7**)
  - `TestWorkspaceGuardsBlockImportPhoneTransferAnd2FA` (**M9**, открытый и закрытый `v3-workspace`)
  - `TestV3ReconnectPauseAccessTLSAndPathHardening` (**H4, M8, M10**: `externalBackupPath`, `>2 MiB` answer read, неизменность `d.config`, нормализация `HTTPS://`, запрет TLS 1.2, эксклюзивный CA-пиннинг, `pause → disconnect → review`, отмена in-flight `ReviewV3Reconnect` при `d.session == nil`, `UpdateV3RelayAccess` в `disconnected` и `removal-pending`, откат `NextToken` при ошибке `d.save()`, немаскируемый HTTP 409, uppercase device ID)
- `internal/syncsession/run_race_test.go`: `TestSessionCloseDoesNotRaceOrBlockInFlightRun` (**H1**)
- `internal/syncrelay/durable_slowbody_test.go`: `TestDurableSlowPostBodyDoesNotBlockConcurrentGetOrRevoke` (**H5** + атомарный `401` после отзыва + отказ на uppercase hex)
- `crypto/v2/password_rune_test.go`: `TestPasswordMinimumCountsUnicodeRunesWithLegacyDecryptCompat` (**H7** + совместимость legacy 12-байтового кириллического контейнера)
- `internal/qrtransfer/transfer_test.go`: `TestInvitationClockSkewAndExactHostBind` (**M10**)
- Обновлены существующие тесты под новые требования безопасности:
  - `v3_devices_test.go` (негативные проверки неверного пароля/TOTP для `RevokeV3Device` — **H3**)
  - `v2_recovery_key_test.go` (переход с хардкодного секрета на `Generate2FA()` — **H2**)
  - `internal/syncpair/request_test.go` (границы clock skew `-61/-60/-1/0/599/600` — **M10**)
- Frontend:
  - `frontend/src/security.test.js`: маппинг ошибок v3/pause/401/2FA в `friendlyBackendError` (**M9**)
  - `frontend/e2e/devices.spec.js`: 3 новых сценария (обязательность пароля при отзыве и передача `(sessionID, password, code, peerID)`, доступность обновления TLS/токена в `disconnected`/`removal-pending`, скрытие v2 export/import и TOTP в `StorageView`/`SecurityView` при активном v3)

## 3. Результаты проверок

Выполнено локально на Windows (`go1.26.4 windows/amd64`, `CGO_ENABLED=1`, Node.js `v26.13.1`):

- `npm --prefix frontend test` — **26/26 passed**
- `npm --prefix frontend run build` — **OK** (`vite build`, 22 Svelte-файла, без ошибок)
- `go vet ./...` — **OK**
- `go build -buildvcs=false ./...` — **OK**
- `go test -buildvcs=false -race -count=1 ./crypto/... ./internal/replicastore ./internal/syncmerge ./internal/syncpair ./internal/syncwire` — **OK**
- `go test -buildvcs=false -race -count=1 ./internal/qrtransfer ./internal/syncrelay ./internal/syncsession ./cmd/private-relay .` — **OK** (все пакеты, с исправлением отдельного самоподписанного ECDSA CA в `security_hardening_test.go` и повторным прогоном `security_hardening_test.go` с `-race`: **PASS**)
- `mobile`: `go test -race -count=1 ./...` — **OK** (`password-saver/mobile/mobileapi`)
- Playwright E2E (`CHROMIUM_PATH` → системный Chrome): `npx playwright test --reporter=line` — **75/75 passed** (`39.6s`)

## 4. Вне рамок этого PR

- Ротация DEK при смене мастер-пароля (**H6** — осознанный trade-off v2, требует отдельного решения по существующим recovery keys).
- Замена зависимости `github.com/hashicorp/vault v1.14.0` на локальный GF(256) Shamir (**M12**).
- Пункты **M1–M7, M11** (доработки legacy v1, `external_backup.go`, HIBP `Add-Padding`, CSP, автоблокировка при сне ОС) и обновление документации/CI под финальный тег `3.0.0`.
- Ручная приёмка на двух физических Windows-машинах и в нативном окне Wails.
