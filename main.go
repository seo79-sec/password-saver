package main

import (
	"context"
	"embed"
	"log"
	"os" // Обязательно добавляем пакет os для экстренного закрытия программы
	"password-saver/antidebug"
	"password-saver/internal/hello"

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

	err := wails.Run(&options.App{
		Title:  "password-saver",
		Width:  1024,
		Height: 768,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 27, G: 38, B: 54, A: 1},
		OnStartup:        app.startup,
		Windows:          &windows.Options{WindowClassName: hello.WindowClass},
		OnBeforeClose:    func(context.Context) bool { app.Logout(); return false },
		OnShutdown:       func(context.Context) { app.Logout() },
		Bind: []interface{}{
			app,
		},
	})

	if err != nil {
		log.Fatal(err)
	}
}
