package hello

import (
	"context"
	"os"
	"testing"
	"time"
)

// Reports the real Windows result even on machines without enrollment.
func TestNativeAvailability(t *testing.T) {
	if os.Getenv("PASSWORDSAVER_TEST_HELLO") != "1" {
		t.Skip("interactive Windows installation required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Check(ctx); err != nil {
		for i := uint32(1); i <= 4; i++ {
			if err.Error() == resultError(i).Error() {
				t.Log(err)
				return
			}
		}
		t.Fatal(err)
	}
	t.Log("Windows Hello доступен")
}
