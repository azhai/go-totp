package totp

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorValues(t *testing.T) {
	errs := []struct {
		err error
		msg string
	}{
		{ErrTOTPNotSetup, "TOTP not setup"},
		{ErrTOTPNotEnabled, "TOTP not enabled"},
		{ErrInvalidCode, "invalid code"},
		{ErrCodeAlreadyUsed, "code already used"},
		{ErrAccountLocked, "account locked"},
		{ErrInvalidBackupCode, "invalid backup code"},
	}

	for _, tc := range errs {
		if tc.err.Error() != tc.msg {
			t.Errorf("error message = %q, want %q", tc.err.Error(), tc.msg)
		}
	}
}

func TestErrorIs(t *testing.T) {
	wrapped := fmt.Errorf("wrapped: %w", ErrInvalidCode)
	if !errors.Is(wrapped, ErrInvalidCode) {
		t.Error("errors.Is() failed for wrapped ErrInvalidCode")
	}

	wrapped2 := fmt.Errorf("wrapped: %w", ErrAccountLocked)
	if !errors.Is(wrapped2, ErrAccountLocked) {
		t.Error("errors.Is() failed for wrapped ErrAccountLocked")
	}
}
