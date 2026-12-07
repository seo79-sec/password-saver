//go:build hellosmoke && production

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	winopts "github.com/wailsapp/wails/v2/pkg/options/windows"
	"password-saver/internal/hello"
)

// Each phase runs in its own process. The path must be a dedicated fixture
// directory. Enrollment refuses an existing profile.
func TestInteractiveHelloLogin(t *testing.T) {
	root, phase := os.Getenv("PASSWORDSAVER_HELLO_FIXTURE"), os.Getenv("PASSWORDSAVER_HELLO_PHASE")
	if root == "" || (phase != "enroll" && phase != "open") {
		t.Skip("isolated Hello fixture required")
	}
	dir := filepath.Join(root, "PasswordSaver", "vaults", "default")
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()
	app := NewApp()
	app.idleTimeout = 5 * time.Minute
	defer app.Logout()
	const password = "Synthetic-Hello-Fixture-428!"
	var page string
	if phase == "enroll" {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("fixture directory must be new", err)
		}
		if err := app.CreateV2Vault(password); err != nil {
			t.Fatal(err)
		}
		if _, err := app.LoginV2(password); err != nil {
			t.Fatal(err)
		}
		if err := app.AddAccount("Synthetic Hello record", "synthetic", "synthetic-fixture"); err != nil {
			t.Fatal(err)
		}
		page = `const info = await app.RegisterWindowsHelloLogin('Synthetic-Hello-Fixture-428!', '', 'PasswordSaver synthetic login');
		if (!info.windowsHelloLogin) throw Error('Включение не подтверждено');
		status.textContent = 'Вход через Hello настроен. Закройте окно, чтобы завершить первый процесс.';`
	} else {
		if !app.GetVaultStatus().WindowsHelloLogin {
			t.Fatal("fixture must be enrolled in a previous process")
		}
		page = `const needs = await app.LoginV2WithWindowsHello();
		if (needs || await app.IsLocked() || (await app.GetAccounts())[0]?.title !== 'Synthetic Hello record')
		  throw Error('Не удалось открыть синтетическую запись');
		status.textContent = 'Синтетическая запись открылась после перезапуска. Закройте окно.';`
	}
	html := `<!doctype html><html lang="ru"><meta charset="utf-8"><title>Вход Windows Hello</title>
<body style="font:18px system-ui;padding:24px"><h1>Проверка входа Windows Hello</h1>
<p>Проверяется временный профиль PasswordSaver. Выберите встроенный Windows Hello.</p>
<button id="run" style="font:inherit">Запустить шаг</button><p role="status" id="status"></p>
<script>
const button = document.getElementById('run');
const status = document.getElementById('status');
button.onclick = async () => {
  const app = window.go.main.App;
  button.disabled = true;
  try { ` + page + ` }
  catch(e) { status.textContent = String(e); button.disabled = false; }
};
</script></body></html>`
	finished := make(chan error, 1)
	helloUI <- func() {
		finished <- wails.Run(&options.App{
			Title: "PasswordSaver · вход Windows Hello (" + phase + ")", Width: 620, Height: 380,
			Windows:     &winopts.Options{WindowClassName: hello.WindowClass, WebviewUserDataPath: t.TempDir()},
			AssetServer: &assetserver.Options{Assets: fstest.MapFS{"index.html": {Data: []byte(html)}}},
			OnStartup:   app.startup, OnDomReady: func(context.Context) { t.Log("Тестовое окно входа готово") },
			Bind: []interface{}{app},
		})
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if phase == "enroll" {
		if !app.GetVaultStatus().WindowsHelloLogin {
			t.Fatal("enrollment did not commit")
		}
		t.Log("HELLO_LOGIN_ENROLL_OK")
	} else {
		list, err := app.GetAccounts()
		if err != nil || len(list) != 1 || list[0].Title != "Synthetic Hello record" {
			t.Fatal("synthetic login did not complete")
		}
		t.Log("HELLO_LOGIN_REOPEN_OK")
	}
}
