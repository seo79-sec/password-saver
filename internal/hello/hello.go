// Package hello requests Windows user consent for an action in an open window.
package hello

import "errors"

const WindowClass = "PasswordSaver.MainWindow"

// The two Windows consent enums have the same first five values.
func resultError(value uint32) error {
	switch value {
	case 0:
		return nil
	case 1:
		return errors.New("Windows не обнаружила устройство проверки Windows Hello")
	case 2:
		return errors.New("Windows Hello не настроен для этого пользователя. Откройте параметры входа Windows")
	case 3:
		return errors.New("Политика Windows запрещает использование Windows Hello")
	case 4:
		return errors.New("Устройство Windows Hello занято. Повторите попытку")
	case 5:
		return errors.New("Исчерпаны попытки проверки Windows Hello")
	case 6:
		return errors.New("Проверка Windows Hello отменена")
	default:
		return errors.New("Windows вернула неизвестный результат проверки")
	}
}
