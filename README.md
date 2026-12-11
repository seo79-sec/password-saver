# 🔐 PasswordSaver Standard 3.0

[![Release](https://img.shields.io/badge/release-v3.0.0-126de0?style=flat-square)](https://github.com/seo79-sec/password-saver/releases/tag/v3.0.0)
[![Platform](https://img.shields.io/badge/Windows-x64-0078D6?style=flat-square&logo=windows)](https://github.com/seo79-sec/password-saver/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8?style=flat-square&logo=go)](go.mod)
[![Svelte](https://img.shields.io/badge/Svelte-5-FF3E00?style=flat-square&logo=svelte)](frontend/package.json)
[![Wails](https://img.shields.io/badge/Wails-v2.17.2-C41E3A?style=flat-square)](wails.json)
[![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20Argon2id-16874f?style=flat-square)](docs/V2_CRYPTO_ARCHITECTURE.md)

**PasswordSaver Standard 3.0.0** — локальный настольный менеджер паролей для Windows x64 с нулевым доверием к облаку, шифрованием **AES-256-GCM + Argon2id**, синхронизацией между устройствами v3, поддержкой **Windows Hello**, усиленной защитой ОС, системным треем и обновлённым современным интерфейсом.

> Хранилище всегда остаётся под вашим контролем: мастер-пароль и открытые записи не покидают устройство без явного зашифрованного обмена с выбранным вами вторым устройством. Архитектура и границы редакций описаны в [docs/EDITIONS.md](docs/EDITIONS.md) и [docs/V3_ARCHITECTURE.md](docs/V3_ARCHITECTURE.md).

---

## ✨ Главное в версии 3.0.0

### 🔄 Синхронизация между устройствами (v3)
- **Три способа обмена** на выбор: локальная сеть (**LAN** без внешнего сервера), ваш собственный **HTTPS-реле (`private-relay`)** или управляемый реле-сервер.
- **Прозрачное подключение устройств**: короткие коды сопряжения, явная сверка криптографического отпечатка (SHA-256), подписанные контрольные точки и пошаговое разрешение конфликтов с учётом причинного порядка (CRDT/SQLite).
- **Бесшовный автозапуск v3** при входе в хранилище, пауза обмена, отзыв устройства со сменой эпохи ключей и возврат в локальный v2-экспорт без потери данных.
- **Мгновенная передача на телефон по QR-коду**: кнопка «Подключить телефон» сразу открывает окно с одноразовым TLS 1.3 QR-приглашением (read-only копия для Android-приложения с явной сверкой отпечатка).

### 🛡️ Безопасность уровня ОС Windows и восстановление доступа
- **Windows Hello**: ежедневная разблокировка хранилища и подтверждение чувствительных операций (для локального v2 и активных v3-хранилищ).
- **Защита ОС Windows**: анти-захват экрана (`WDA_EXCLUDEFROMCAPTURE`), автоматическая блокировка при `Win+L`, нативная очистка буфера обмена с защитой от истории буфера Windows и системный трей (сворачивание в трей, автоблокировка при сворачивании).
- **Полная система восстановления доступа**:
  - **2FA (TOTP)** + **8 одноразовых резервных кодов** (доступны на v2 и активных v3-хранилищах);
  - **Одиночный бумажный ключ (Paper Key)** с печатным QR-листом и **схема Шамира 2 из 3**;
  - **Атомарное восстановление мастер-пароля** для активных v3-хранилищ с журналом восстановления;
  - **Центр готовности восстановления** в разделе «Безопасность» с диагностикой и рекомендациями.
- **Проверка утечек (HIBP)** по явному согласию (локальный SHA-1, отправляется только 5-символьный префикс; открытые пароли не передаются).

### 🎨 Интерфейс и ежедневное удобство
- **Master-Detail инспектор записей**, офлайн-аватары доменов, избранное, URL, заметки, встроенный **2FA/TOTP-генератор** для записей, история паролей, генератор парольных фраз и горячие клавиши (`Ctrl+F`, `Ctrl+N`, `Ctrl+L`).
- **Безопасный импорт CSV** из браузеров с предпросмотром и защитой от дубликатов.
- **Четыре темы оформления**: Светлая, Тёмная, Системная и праздничная **Зимняя тема** (гирлянда, снегопад, снежные шапки на элементах интерфейса, заснеженные ёлочки и снеговики с поддержкой `prefers-reduced-motion`).
- **Официальный установщик Windows (`Setup.exe`)** и портативный **ZIP-архив** с манифестами **SHA-256** и GitHub Build Provenance Attestation.

---

## 📦 Установка (Windows x64)

Скачайте релиз со страницы [GitHub Releases](https://github.com/seo79-sec/password-saver/releases/latest):

1. **Установщик (`PasswordSaver-Standard-3.0.0-Windows-x64-Setup.exe`)** — устанавливает приложение в `%LOCALAPPDATA%\Programs\PasswordSaver`, создаёт ярлыки в меню «Пуск» и на рабочем столе, регистрирует приложение в «Установленные приложения». При удалении зашифрованные хранилища пользователя сохраняются.
2. **Портативный архив (`PasswordSaver-Standard-3.0.0-Windows-x64.zip`)** — распакуйте в любую папку и запустите `password-saver.exe`.

Для работы приложения требуется **Microsoft Edge WebView2 Runtime** (уже встроен в Windows 11 и большинство систем Windows 10).

### Проверка целостности (PowerShell)

```powershell
# Проверка установщика
$setup = 'PasswordSaver-Standard-3.0.0-Windows-x64-Setup.exe'
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
(Get-Content "$setup.sha256" -Raw).Trim() -ceq "$hash  $setup"

# Проверка ZIP-архива
$zip = 'PasswordSaver-Standard-3.0.0-Windows-x64.zip'
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
(Get-Content "$zip.sha256" -Raw).Trim() -ceq "$zipHash  $zip"
```

---

## 🔒 Хранилище и приватность

- Рабочие файлы на Windows хранятся отдельно от исполняемого файла — в `%LOCALAPPDATA%\PasswordSaver\vaults\default`.
- Новые установки сразу создают формат **v2** (`vault_data.v2.enc`, `vault_data.v2.enc.bak`, `vault_format.state`); при включении синхронизации создаётся рабочая копия **v3** (`v3-workspace`) с сохранением v2-якоря.
- Старый формат v1 (`vault_data.enc`) поддерживается для чтения и явной миграции на v2 с сохранением исходных файлов.
- При блокировке интерфейс очищает чувствительные данные и останавливает активный обмен/QR-сеансы.

---

## 🛠️ Сборка из исходников и тесты

Требования:
- **Go 1.27.5+** (согласно `go.mod`)
- **Node.js 24** и npm
- **Wails CLI v2.17.2**
- Для Windows-сборки и установщика: Windows 10/11, MinGW-w64, WebView2 и **NSIS 3.11** (опционально для `-nsis`)

```powershell
# Фронтенд: зависимости, тесты и сборка
cd frontend
npm ci
npm test
npm run build
cd ..

# Backend: тесты, статический анализ и проверка уязвимостей
go test ./...
go vet ./...
node .github/scripts/check_govulncheck.mjs ./...

# Сборка Windows-приложения (и установщика с флагом -nsis)
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2
wails build -platform windows/amd64 -clean
```

Подробная инструкция по выпуску и проверке артефактов — в [docs/RELEASING.md](docs/RELEASING.md) и [docs/RELEASE_NOTES_V3.0.0.md](docs/RELEASE_NOTES_V3.0.0.md).

---

## 👥 Команда

PasswordSaver создан студентами МТУСИ в рамках учебной практики:

- **Дрейман А.Э.** — архитектура, криптография, синхронизация v3, интеграция frontend/backend и документация.
- **Лосев И.К.** — UI/UX, логика Svelte и разработка Telegram-бота.
- **Егоров С.А.** — тестирование, алгоритмы безопасности и разработка VK-бота.

Сделано с ❤️ для безопасного интернета.
