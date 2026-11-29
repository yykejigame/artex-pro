package agent

import (
	"testing"
	"time"
)

func TestClampMaxDurationUsesOwnBudgetWhenNoDeadline(t *testing.T) {
	got, clamped := clampMaxDuration(0, 3*time.Minute)
	if got != 3*time.Minute || clamped {
		t.Fatalf("got %v clamped=%v", got, clamped)
	}
}

func TestClampMaxDurationZeroOwnBudgetStaysUnlimited(t *testing.T) {
	got, clamped := clampMaxDuration(0, 0)
	if got != 0 || clamped {
		t.Fatalf("got %v clamped=%v", got, clamped)
	}
}
