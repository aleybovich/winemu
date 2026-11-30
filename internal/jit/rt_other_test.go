//go:build !(darwin && arm64)

package jit

import (
	"errors"
	"testing"
)

func TestUnavailable(t *testing.T) {
	if Available {
		t.Fatal("Available on an unsupported host")
	}
	if _, err := NewArena(1 << 14); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("NewArena: %v, want ErrUnavailable", err)
	}
}
