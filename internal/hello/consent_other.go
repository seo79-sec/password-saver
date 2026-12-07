//go:build !windows

package hello

import (
	"context"
	"errors"
)

func Check(context.Context) error                      { return errors.New("Windows Hello доступен в Windows 11") }
func Verify(ctx context.Context, message string) error { return Check(ctx) }
func Device() (string, error)                          { return "", Check(context.Background()) }
func WindowHandle() (uintptr, error)                   { return 0, Check(context.Background()) }
