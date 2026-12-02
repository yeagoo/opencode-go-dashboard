package lock

import (
	"path/filepath"
	"testing"
)

func TestFileLockExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".gateway.lock")

	l1, err := Acquire(p)
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}

	if _, err := Acquire(p); err == nil {
		_ = l1.Release()
		t.Fatalf("second Acquire succeeded while lock held")
	}

	if err := l1.Release(); err != nil {
		t.Fatalf("Release failed: %v", err)
	}

	l2, err := Acquire(p)
	if err != nil {
		t.Fatalf("Acquire after Release failed: %v", err)
	}
	_ = l2.Release()
}
