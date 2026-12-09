# Подготовка выпусков PasswordSaver Standard для Windows

## Windows 3.0.0-rc.1

Для текущего кандидата используйте [release notes](RELEASE_NOTES_V3_0_RC1.md)
и [матрицу приёмки](WINDOWS_3_0_RC1_ACCEPTANCE.md). CI сохраняет Windows file/
product version `3.0.0.0`, проверяет frontend `3.0.0` и `releaseCandidate=rc.1`,
создаёт `PasswordSaver-Standard-3.0.0-rc.1-Windows-x64.zip`. README фиксирует
номер кандидата, SHA checkout, source ref и CI URL; SHA-256 ZIP/EXE проверяется
после скачивания отдельным job. Allowlist ZIP прежний: EXE, README, SHA256SUMS.

Выберите **один** canonical ZIP из конкретного успешного run и закрепите его
SHA-256 в отчёте. Нативные сценарии выполняются именно на его EXE, а не на
новой локальной пересборке. PR merge-ref — кандидат для проверки ветки,
не финальный SHA `main`. После merge стабильный кандидат берётся из CI
самого проверяемого `main` и повторно проходит требуемую нативную приёмку.
Сборка/загрузка Actions artifact не означает создание тега или Release.
Публикация 3.0 выполняется только после решения владельца по открытым gate.

## Установщик Windows x64

Из корня checkout на Windows с Go из `go.mod`, Node.js 24 и NSIS 3.11 в `PATH`:

```powershell
go install github.com/wailsapp/wails/v2/cmd/wails@v2.12.0
wails build -platform windows/amd64 -nsis
Get-FileHash -Algorithm SHA256 build/bin/password-saver-amd64-installer.exe
```

CI выкладывает установщик и файл SHA-256 в отдельный Actions artifact с суффиксом
`-Setup`. Версия берётся из `wails.json`. Установка для текущего пользователя
создаёт запись PasswordSaver в «Установленные приложения» и ярлыки на рабочем
столе и в меню «Пуск». Каталог программы — `%LOCALAPPDATA%\Programs\PasswordSaver`.
Установка поверх предыдущей версии из этого канала использует тот же каталог и запись.

Перед удалением завершите обмен и сохраните изменения, затем закройте приложение.
Из «Настройки» → «О приложении» → «Удалить PasswordSaver» можно открыть список
установленных приложений. В распакованной версии этот экран показывает путь к EXE.
Удаление убирает файлы программы и ярлыки. Хранилище, локальные резервные копии
и встроенное LAN-реле остаются в `%LOCALAPPDATA%\PasswordSaver\vaults\default`.
Старые хранилища и внешние копии, экспорты и данные отдельного реле остаются
в выбранных для них папках, в том числе если файлы находятся рядом с программой.

Сценарий `.github/scripts/test_windows_installer.ps1` выполняется на чистом
Windows runner. Он проверяет установку, обновление поверх синтетической старой
регистрации, отказ в удалении запущенной программы, SHA-256 пользовательских
файлов после удаления и повторную установку.

## Историческая инструкция 2.5.0

## Кандидат из проверенного коммита

CI собирает Windows x64 ZIP из SHA, указанного в запуске, и публикует его на
14 дней в **Actions → CI → Run summary → Artifacts**. Для повторной сборки
доступен **Actions → Build Windows release candidate → Run workflow** с
выбором `main`. Оба пути выполняют один workflow. В нём есть Linux-тесты Go
и race detector, vet, frontend-тесты, Playwright, Windows-тесты Go, сборка
Wails и запуск EXE в изолированном профиле. Запуск процесса подтверждает
старт. Приёмка окна Wails/WebView2 и системных диалогов записывается отдельно.

Для выпуска используйте прогон на точном проверенном коммите **после merge**
в `main`. Проверьте SHA и строку `Source: refs/heads/main` в README внутри
ZIP. Кандидаты из веток и PR подходят для проверки изменений.
Кандидат из `main` берётся из его собственного успешного прогона.

## Скачать и проверить

1. Войдите в GitHub и скачайте артефакт
   `PasswordSaver-Standard-2.5.0-Windows-x64`.
2. Распакуйте внешнюю загрузку Actions. В ней находятся
   `PasswordSaver-Standard-2.5.0-Windows-x64.zip` и одноимённый
   файл с окончанием `.zip.sha256`.
3. Сверьте ZIP и извлечённый EXE. Независимый Linux job в CI скачивает
   опубликованный артефакт, проверяет оба SHA-256 по результату Windows
   сборки и сверяет точный список файлов. Оба хеша есть в Summary прогона
   и в аннотации задания проверки.

   ```powershell
   $archive = 'PasswordSaver-Standard-2.5.0-Windows-x64.zip'
   $zipHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
   if ((Get-Content -LiteralPath ($archive + '.sha256') -Raw).TrimEnd() -cne "$zipHash  $archive") {
     throw 'ZIP SHA-256 mismatch'
   }
   $output = Join-Path ([IO.Path]::GetTempPath()) ('passwordsaver-verify-' + [Guid]::NewGuid())
   Expand-Archive -LiteralPath $archive -DestinationPath $output
   $exe = Join-Path $output 'PasswordSaver/password-saver.exe'
   $exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
   $manifest = Join-Path $output 'PasswordSaver/SHA256SUMS.txt'
   if ((Get-Content -LiteralPath $manifest -Raw).TrimEnd() -cne "$exeHash  password-saver.exe") {
     throw 'EXE SHA-256 mismatch'
   }
   ```

Внутри ZIP допустимы ровно `PasswordSaver/password-saver.exe`,
`PasswordSaver/README.txt` и `PasswordSaver/SHA256SUMS.txt`. Хранилища,
ключи восстановления, тестовые данные, резервные и диагностические
копии остаются вне архива. Для запуска распакованного EXE требуется
Microsoft Edge WebView2 Runtime.

## Финальное решение и публикация

1. Сверьте зелёный CI и хеши с коммитом `main`. Пройдите и зафиксируйте
   [план приёмки Windows](WINDOWS_MANUAL_TEST.md) на этом же EXE. Просмотрите
   [описание выпуска](RELEASE_NOTES_V2.5.0.md) и [изменения](../CHANGELOG.md).
2. После отдельного решения о выпуске создайте тег `v2.5.0` именно на
   проверенном SHA `main`. На странице **GitHub Releases → Draft a new release**
   выберите этот тег и приложите проверенные ZIP и `.zip.sha256` из того же
   прогона. Вставьте release notes. Сверьте SHA-256 после скачивания из черновика
   и опубликуйте его после финального подтверждения.
3. Существующие тег и релиз `v2.0.0` сохраняются. Workflow и заметки версии
   2.0.0 относятся к прежнему выпуску.

Сборка кандидата работает с правами чтения и создаёт только Actions artifact.
Подготовка версии 2.5.0 не создаёт тег или GitHub Release.
