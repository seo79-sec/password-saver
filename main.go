package main

import (
	"context"
	"embed"
	"log"
	"os" // Обязательно добавляем пакет os для экстренного закрытия программы
	"password-saver/antidebug"
	"password-saver/internal/hello"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// МГНОВЕННЫЙ АУДИТ СРЕДЫ ЗАПУСКА
	// Проверяем наличие отладчика до того, как загрузится интерфейс
	if antidebug.Check() {
		os.Exit(1) // Убиваем процесс без лишних окон и логов
	}

	app := NewApp()

	window := &options.App{
		Title:  "PasswordSaver",
		Width:  1024,
		Height: 768,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 27, G: 38, B: 54, A: 1},
		OnStartup:        app.startup,
		Windows:          &windows.Options{WindowClassName: hello.WindowClass},
		OnBeforeClose:    func(context.Context) bool { return app.handleBeforeClose() },
		OnShutdown:       func(context.Context) { app.shutdown() },
		Bind: []interface{}{
			app,
		},
	}
	if runtime.GOOS == "windows" {
		window.Frameless = true
		window.MinWidth = 640
		window.MinHeight = 480
	}
	err := wails.Run(window)

	if err != nil {
		log.Fatal(err)
	}
}
