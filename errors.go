package totp

import "errors"

var (
	ErrTOTPNotSetup      = errors.New("TOTP not setup")
	ErrTOTPNotEnabled    = errors.New("TOTP not enabled")
	ErrInvalidCode       = errors.New("invalid code")
	ErrCodeAlreadyUsed   = errors.New("code already used")
	ErrAccountLocked     = errors.New("account locked")
	ErrInvalidBackupCode = errors.New("invalid backup code")
)
