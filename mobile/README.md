# Android QR transfer demo

Отдельный Android-проект с нативной Java Activity и переносимым Go-кодом.
Windows остаётся на Wails **v2.12.0**. Здесь нет Wails v3, редактирования
записей или двустороннего обмена. Режим — одна полученная копия для чтения.
Используйте синтетическое хранилище для демонстрации.

## Проверенный набор инструментов (Windows, 06.12.2026)

| Инструмент | Версия |
| --- | --- |
| Go | 1.26.4, windows/amd64 |
| Microsoft OpenJDK | 21.0.13.1+2-LTS |
| Android command-line tools | 22.0, архив `commandlinetools-win-15859902_latest.zip` |
| SDK platform / build tools | android-35 / 35.0.0 |
| NDK | r27c, 27.2.12479018 |
| Gradle / Android Gradle Plugin | 8.9 / 8.7.3 |
| gomobile / gobind | `golang.org/x/mobile v0.0.0-20261202152028-1141fba19917` |
| ZXing core | 3.5.3 (Apache-2.0) |
| adb, использованный для установки | 1.0.41, 37.0.1-15733141 |

`x/mobile` закреплён в отдельном `mobile/go.mod` (BSD-3-Clause). Android
импортирует `internal/syncpair`, `internal/syncwire` и `internal/qrtransfer`
через отдельный Go-модуль с `replace password-saver => ..`; Wails и SQLite
в мобильный интерфейс не включаются. Приложение рассчитано на Android 9+
(API 28), APK содержит `arm64-v8a`.

Сначала был собран и установлен минимальный APK с `Mobileapi.probe()`:
он выполнял настоящий signed request → HPKE answer → OpenAnswer через JNI,
а нативная камера подтверждала получение preview frames. На реальном
Samsung получены `Go/syncpair OK · arm64` и `Camera preview frames OK`.
Только затем добавлен экран переноса. Начальное предупреждение Android
о 16-КБ выравнивании устранено флагом линковщика ниже; проверка `zipalign`
для 16 КБ проходит.

## Сборка

Требуется установленный Go 1.26.4, JDK и Android SDK. Пример подготовки SDK:

```powershell
$env:JAVA_HOME = 'C:\path\to\jdk-21'
$env:ANDROID_HOME = 'C:\path\to\android-sdk'
& "$env:ANDROID_HOME\cmdline-tools\latest\bin\sdkmanager.bat" 'platforms;android-35' 'build-tools;35.0.0' 'ndk;27.2.12479018'
# Примите необходимые лицензии SDK через sdkmanager --licenses.
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\27.2.12479018"
.\mobile\build.ps1
```

Скрипт собирает закреплённый `gobind` локально, вызывает:

```text
go tool gomobile bind -target=android/arm64 -androidapi=26 -javapkg=io.passwordsaver -ldflags=-extldflags=-Wl,-z,max-page-size=16384 -o android/app/libs/mobile.aar ./mobileapi
```

Затем Gradle wrapper собирает `assembleDebug`. Wrapper закрепляет Gradle 8.9
и SHA-256 дистрибутива. Для уже установленного Gradle 8.9 поддержан параметр
`-GradleCommand 'C:\path\to\gradle-8.9\bin\gradle.bat'` — этот вариант
успешно использован локально. Выход:
`mobile/android/app/build/outputs/apk/debug/app-debug.apk`.
AAR, APK, SDK, NDK и локальные ключи подписи не добавляются в Git.

Проверка и установка:

```powershell
& "$env:ANDROID_HOME\build-tools\35.0.0\zipalign.exe" -c -P 16 -v 4 .\mobile\android\app\build\outputs\apk\debug\app-debug.apk
adb install -r .\mobile\android\app\build\outputs\apk\debug\app-debug.apk
adb shell am start -n io.passwordsaver.transferdemo/io.passwordsaver.demo.MainActivity
Get-FileHash .\mobile\android\app\build\outputs\apk\debug\app-debug.apk -Algorithm SHA256
```

Windows собирается прежней командой `wails build -platform windows/amd64`.
Она обновляет Go/Wails-биндинги и встраивает собранный frontend.

## Демонстрация

1. Подготовьте новый пустой временный LOCALAPPDATA. Для двух синтетических
   записей есть явная opt-in фикстура (отказывает непустому каталогу):

   ```powershell
   $demoRoot = Join-Path $env:TEMP ('PasswordSaverQR-' + [guid]::NewGuid().ToString('N'))
   New-Item -ItemType Directory $demoRoot
   $env:PASSWORDSAVER_NATIVE_DEMO_DIR = $demoRoot
   go test . -run '^TestNativePhoneDemoFixture$' -count=1
   Remove-Item Env:PASSWORDSAVER_NATIVE_DEMO_DIR
   $env:LOCALAPPDATA = $demoRoot
   Start-Process .\build\bin\password-saver.exe -WorkingDirectory $demoRoot
   ```

   Пароль только этой синтетической фикстуры:
   `Synthetic-QR-Demo-Password-2026`. TOTP в ней выключен.
2. Разблокируйте Windows, откройте «Устройства» → «Передать на телефон».
   Выберите IPv4-адрес Windows в одной частной сети с телефоном. При
   необходимости явно разрешите входящее соединение этому EXE в частной
   сети Windows. Приложение не изменяет firewall автоматически.
3. На Android нажмите «Сканировать QR», разрешите камеру и наведите её
   на QR Windows. На телефоне появится «Подтвердите на Windows» и полный
   SHA-256 отпечаток подписанного запроса, связанного с ключами телефона.
4. Сравните все 64 hex-символа на обоих устройствах. Только после совпадения
   отметьте checkbox на Windows и нажмите «Подтвердить этот телефон».
   Если сканируют несколько устройств, Windows показывает отдельные
   отпечатки; разрешение получает только выбранный.
5. Телефон проверит и расшифрует ответ, сохранит проверенную копию, затем
   покажет «Копия открыта», число, названия, логины и исходные ID записей.
   Пароли остаются внутри зашифрованной копии и не выдаются Java UI.
6. Нажмите Home и вернитесь: список закрыт. «Открыть сохранённую копию»
   проверяет локальную копию заново. Полный перезапуск процесса также
   сохраняет возможность открыть её через Android Keystore.

Дополнительный явно обозначенный вариант для отладки по USB:
выберите `127.0.0.1` на Windows и настройте `adb reverse tcp:PORT tcp:PORT`
для порта из приглашения. TLS/pin не отключаются. Основной реальный прогон
выполнен по LAN, без `adb reverse`.

## Формат и гарантии прототипа

QR — канонический JSON до 2048 байтов: `v=1`, случайный 128-битный `id`,
`url=https://IPv4:port/transfer/id`, `expires`, 256-битный controller fingerprint
и SHA-256 DER сертификата. В QR нет записей, приватных ключей или DEK.
Доверие начинается со сканирования QR в доверенном разблокированном окне
Windows. Приглашение живёт пять минут; выдача не продлевает срок.

Разрешены только явные частные/loopback IPv4, HTTPS, точный путь и порт;
userinfo, query, fragment, некорректные версии и неканонический JSON
отклоняются. Клиент запрещает redirects и proxy. TLS 1.3 проверяет pin,
имя/IP, срок сертификата и server-auth usage; для ровно закреплённого
самоподписанного сертификата создаётся локальный trust anchor. Глобального
отключения доверия к сертификатам нет: `VerifyConnection` выполняет эти
проверки целиком. Отдельно `OpenAnswer` проверяет controller fingerprint,
подпись, принадлежность запроса и ключ получателя.

Используются неизменённые подписанные request/answer из `syncpair`.
Request ограничен 512 байтами; ответ — 8 МиБ + 4 КиБ. До подтверждения
Windows не выдаёт ответ. Запрос получения дополнительно подписан ключом
телефона; чужой телефон не получает даже закэшированный ответ. Один
подтверждённый request fingerprint расходует приглашение. Повтор того же
получателя возвращает **те же** зашифрованные байты до истечения/закрытия.
Чужому получателю второй ответ не выпускается. Ограничение — четыре
кандидата на приглашение. Закрытие экрана, logout, блокировка или TTL
останавливают сервер и освобождают исходный снимок.

Каждое приглашение использует отдельное временное пространство `syncpair`.
Оно не меняет постоянное членство v3, не включает синхронизацию и не
переносит TOTP, мастер-пароль, recovery key или настройки Windows.
Данные Account сохраняют исходные ID; для `syncwire` ID дополнительно
сопоставляется с доменно разделённым SHA-256. Перед показом проверяются
checkpoint, число версий, тип Put, канонические поля и уникальность ID.

## Хранение и фон Android

Пока ответ не получен и не проверен, файла/новой копии в списке нет.
Приватные ключи подключения живут только в Go RAM и не сохраняются.
При сетевом обрыве кнопка «Повторить получение» использует тот же запрос
и ключи. После ухода в фон незавершённое подключение отменяется; для новой
попытки после потери этих RAM-ключей требуется новое приглашение Windows.
Это не возобновление незаконченного подключения после перезапуска процесса.

Проверенные записи шифруются независимым случайным 256-битным DEK через
AES-GCM. DEK оборачивается неэкспортируемым AES-GCM ключом Android Keystore
с `unlockedDeviceRequired`; одна версия файла с wrapped DEK и ciphertext
публикуется через AtomicFile только после проверки. Хранение внутреннее,
`allowBackup=false`, `FLAG_SECURE`; логирование записей и ключей отсутствует.
При уходе в фон удаляются UI-строки и доступные буферы/ссылки, сеть отменяется.
Физическое стирание всех временных копий строк управляемой памяти не
гарантируется. Для повторного открытия нужен разблокированный Android;
отдельный мастер-пароль прототипа пока не вводится.

## Выполненные проверки и пределы

Реальный телефон: **Samsung SM-S938B, Android 17 / API 37, arm64-v8a**.
Эмулятор не использовался. Через настоящую камеру отсканирован QR Windows,
владелец подтвердил телефон, открылись две записи с ID
`10000000000000000000000000000001` и `10000000000000000000000000000002`.
Они совпали с исходной Windows-фикстурой. Проверены уход в фон, повторное
открытие, полный перезапуск и открытие сохранённой копии. При повреждении
ciphertext в тестовом внутреннем файле показан отказ без списка записей;
исходная зашифрованная тестовая копия затем восстановлена.

Автотесты проверяют истёкший/использованный QR, отмену, отсутствие ответа
до согласия, неверный pin и имя сертификата, чужой controller/request
fingerprint и ключ получателя, подмену/превышение размера ответа, обрыв тела
и повтор, границы разбора, полную разблокировку/TOTP и отмену при logout.
Конкурентный выбор проверен с двумя независимыми Go-клиентами/ключами;
**двух физических телефонов для одновременного сканирования не было**.
Негативные TLS/сетевые сценарии автоматизированы в общем Go-коде, а не
выданы за отдельные физические прогоны на двух устройствах.

Команды проверок приведены также в PR и `docs/PROGRESS.md`.

## Артефакты этой сборки и прошедшие команды

Окончательный APK установлен на указанный реальный Samsung; после обновления
повторно проверены закрытие списка при уходе в фон и открытие сохранённых
двух записей. APK — debug-сборка для демонстрации, исходники и Gradle wrapper
в PR, SDK/NDK и бинарный APK остаются локальными.

Абсолютный путь:

```text
C:\Users\artem\.codex\.chatgpt-projects\g-p-6afcccf88aa48191acc904ae204cef45\password-saver-android\mobile\android\app\build\outputs\apk\debug\app-debug.apk
```

SHA-256 APK:
`321bdbbfe09c1673aea012ba749a8456f4f2671c0c29d49319a61b16a972e7e5`.

SHA-256 повторно собранного Windows EXE:
`7d2e5cec5af67892d92098af7db4b708de1b2dcf76ce4e113553d59281668c1a`.

Реально прошли:

- `go test ./...` из корня (frontend собран).
- `go test -race ./internal/qrtransfer ./internal/syncpair`.
- `go test -race ./internal/qrtransfer ./internal/syncpair . -run 'TestTransfer|TestInvitation|TestPhoneTransfer|TestV3Pairing'`.
- `go test -race ./...` из `mobile`.
- `npm test` (25) и `npm run build` из `frontend`.
- `npx playwright test phone-transfer.spec.js redesign.spec.js` (16), затем повтор тестов phone-transfer (2) после добавления состояния истёкшего приглашения.
- `mobile/build.ps1 -GradleCommand ...gradle-8.9\bin\gradle.bat`.
- `wails build -platform windows/amd64`.
- `zipalign -c -P 16 -v 4 ...app-debug.apk`; все ELF LOAD сегменты имеют alignment `0x4000`.
