//go:build hellosmoke && production

package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	winopts "github.com/wailsapp/wails/v2/pkg/options/windows"
	"password-saver/internal/hello"
)

// WebView2 initializes COM on the initial OS thread. Go runs individual tests
// on worker goroutines, so dispatch the Wails event loop back to that thread.
var helloUI = make(chan func())

func TestMain(m *testing.M) {
	done := make(chan int, 1)
	go func() { done <- m.Run() }()
	for {
		select {
		case run := <-helloUI:
			run()
		case code := <-done:
			os.Exit(code)
		}
	}
}

// Explicit opt-in interactive test. Only the synthetic vault in TempDir is opened.
func TestInteractiveHello(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "PasswordSaver", "vaults", "default")
	restore := setStorageDirectoryOverrideForTest(dir)
	defer restore()
	app := NewApp()
	app.idleTimeout = 5 * time.Minute
	const password = "Synthetic-Hello-Fixture-428!"
	if err := app.CreateV2VaultWithHint(password, "set", "Лесное озеро"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.LoginV2(password); err != nil {
		t.Fatal(err)
	}
	defer app.Logout()
	var mu sync.Mutex
	var successes, cancellations int
	app.hello.verify = func(ctx context.Context, message string) error {
		err := hello.Verify(ctx, message)
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			successes++
		} else if err.Error() == "Проверка Windows Hello отменена" {
			cancellations++
		}
		t.Logf("%s: %v", message, err)
		return err
	}
	page := `<!doctype html><html lang="ru"><meta charset="utf-8"><title>Проверка Windows Hello</title>
<body style="font:18px system-ui;padding:24px"><h1>Проверка Windows Hello</h1>
<p>Временный профиль PasswordSaver. Дождитесь системного окна после каждого нажатия.</p>
<button id="next" style="font:inherit">1. Подтвердить включение</button><p role="status" id="status"></p>
<script>
let step = 0;
next.onclick = async () => {
  const app = window.go.main.App;
  next.disabled = true;
  const status = document.getElementById('status');
  let token;
  try {
    token = await app.BeginWindowsHello(step ? 'delete-hint' : 'enable', step ? '' : 'Synthetic-Hello-Fixture-428!', '');
    if (step === 1) {
      try { await app.VerifyWindowsHello(token); throw Error('Нужно нажать «Отмена» в окне Windows. Повторите шаг.'); }
      catch(e) { if (!String(e).includes('Проверка Windows Hello отменена')) throw e; }
      if (!(await app.GetMasterPasswordHintStatus()).configured) throw Error('Подсказка исчезла после отмены');
    } else {
      await app.VerifyWindowsHello(token);
      await app.CommitWindowsHello(token);
    }
    step++;
    status.textContent = ['','Включение подтверждено. В следующем системном окне нажмите «Отмена».','Подсказка сохранилась. Теперь подтвердите удаление.','Подсказка удалена. Закройте это окно.'][step];
    next.textContent = ['','2. Открыть проверку и отменить','3. Подтвердить удаление','Готово'][step];
  } catch(e) { status.textContent = String(e); }
  finally { if (token) await app.CancelWindowsHello(token); next.disabled = step >= 3; }
};
</script></body></html>`
	finished := make(chan error, 1)
	helloUI <- func() {
		finished <- wails.Run(&options.App{
			Title: "PasswordSaver · тест Windows Hello", Width: 620, Height: 380,
			Windows:     &winopts.Options{WindowClassName: hello.WindowClass, WebviewUserDataPath: t.TempDir()},
			AssetServer: &assetserver.Options{Assets: fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte(page)}}},
			OnStartup:   app.startup, OnDomReady: func(context.Context) { t.Log("Тестовое окно готово") }, Bind: []interface{}{app},
		})
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	_, exists, err := readMasterHintRecord(dir)
	if err != nil || exists || successes < 2 || cancellations < 1 {
		t.Fatal("Нативная проверка не завершена", successes, cancellations, exists, err)
	}
}
