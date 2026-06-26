package totp

import (
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/azhai/go-totp/models"
)

// Options configures a TOTP instance.
type Options struct {
	Enable bool   // whether TOTP is enabled
	Secret string // 32-byte hex-encoded master key (64 chars)
	DBPath string // SQLite database path for TOTP data
	Issuer string // issuer name shown in authenticator apps
}

type TOTP struct {
	masterKey []byte
	issuer    string
	*Storage
}

func NewTOTP(storage *Storage, masterKey []byte, issuer string) *TOTP {
	return &TOTP{
		Storage:   storage,
		masterKey: masterKey,
		issuer:    issuer,
	}
}

// NewTOTPFromOptions creates a TOTP instance from Options.
// Returns nil if TOTP is disabled or the secret is invalid.
func NewTOTPFromOptions(opts Options) *TOTP {
	if !opts.Enable || opts.Secret == "" {
		return nil
	}

	masterKey, err := hex.DecodeString(opts.Secret)
	if err != nil || len(masterKey) != 32 {
		slog.Error("invalid TOTP_SECRET: must be 32 bytes hex-encoded (64 chars)")
		return nil
	}

	dbPath := opts.DBPath
	if dbPath == "" {
		dbPath = "/var/lib/gorch/db"
	}

	dbDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		slog.Error("failed to create TOTP db directory", "path", dbDir, "error", err)
		return nil
	}

	storage, err := InitDB(dbPath)
	if err != nil {
		slog.Error("failed to init TOTP database", "path", dbPath, "error", err)
		return nil
	}

	obj := NewTOTP(storage, masterKey, opts.Issuer)
	slog.Info("TOTP initialized", "db", dbPath)
	return obj
}

func (h *TOTP) IsEnabled() bool {
	return h.Storage != nil && h.masterKey != nil
}

func (h *TOTP) Issuer() string {
	return h.issuer
}

func (h *TOTP) Decrypt(binding *models.Binding) ([]byte, error) {
	return DecryptSecret(binding.SecretEnc, h.masterKey)
}

// SetupResult holds the data returned by SetupTOTP.
type SetupResult struct {
	Secret      string   `json:"secret"`
	QRCode      string   `json:"qrCode"`
	BackupCodes []string `json:"backupCodes"`
}

// SetupTOTP generates a new TOTP secret for the user, encrypts it,
// saves backup codes, and returns the secret, QR code, and backup codes.
func (h *TOTP) SetupTOTP(userID string) (*SetupResult, error) {
	secret, err := GenerateSecret(userID, h.issuer)
	if err != nil {
		return nil, err
	}

	secretEnc, err := EncryptSecret([]byte(secret), h.masterKey)
	if err != nil {
		return nil, err
	}

	backupCodes, err := GenerateBackupCodes(10)
	if err != nil {
		return nil, err
	}

	codeHashes := make([]string, len(backupCodes))
	for i, code := range backupCodes {
		codeHashes[i] = HashBackupCode(code)
	}

	if err := h.Storage.SaveBackupCodes(userID, codeHashes); err != nil {
		return nil, err
	}

	binding := &models.Binding{
		UserID:    userID,
		SecretEnc: secretEnc,
		Enabled:   false,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if err := h.Storage.SaveBinding(binding); err != nil {
		return nil, err
	}

	otpauthURI := GenerateOTPAuthURI(secret, userID, h.issuer)
	qrCode, err := GenerateQRCode(otpauthURI)
	if err != nil {
		return nil, err
	}

	return &SetupResult{
		Secret:      secret,
		QRCode:      qrCode,
		BackupCodes: backupCodes,
	}, nil
}

// VerifySetup enables TOTP for the user after verifying the first code.
func (h *TOTP) VerifySetup(userID, code string) error {
	binding, err := h.Storage.GetBinding(userID)
	if err != nil || binding == nil {
		return ErrTOTPNotSetup
	}

	secret, err := DecryptSecret(binding.SecretEnc, h.masterKey)
	if err != nil {
		return err
	}

	valid, _, err := VerifyTOTP(string(secret), code)
	if err != nil || !valid {
		return ErrInvalidCode
	}

	binding.Enabled = true
	binding.UpdatedAt = time.Now()
	return h.Storage.SaveBinding(binding)
}

// Verify checks a TOTP code for an enabled user.
// Returns nil on success, or an error on failure.
func (h *TOTP) Verify(userID, code string) error {
	binding, err := h.Storage.GetBinding(userID)
	if err != nil || binding == nil || !binding.Enabled {
		return ErrTOTPNotEnabled
	}

	if binding.LockedUntil != nil && time.Now().Before(*binding.LockedUntil) {
		return ErrAccountLocked
	}

	secret, err := DecryptSecret(binding.SecretEnc, h.masterKey)
	if err != nil {
		return err
	}

	valid, window, err := VerifyTOTP(string(secret), code)
	if err != nil {
		return err
	}

	if !valid {
		newAttempts := binding.FailedAttempts + 1
		var lockedUntil *time.Time
		if newAttempts >= 5 {
			t := time.Now().Add(15 * time.Minute)
			lockedUntil = &t
		}
		h.Storage.UpdateFailedAttempts(userID, newAttempts, lockedUntil)
		return ErrInvalidCode
	}

	used, err := h.Storage.IsCodeUsed(userID, window, code)
	if err != nil {
		return err
	}
	if used {
		return ErrCodeAlreadyUsed
	}

	if err := h.Storage.SaveUsedCode(userID, window, code); err != nil {
		return err
	}

	return h.Storage.UpdateFailedAttempts(userID, 0, nil)
}

// VerifyBackup verifies a backup code for the user.
func (h *TOTP) VerifyBackup(userID, code string) error {
	codeHash := HashBackupCode(code)
	backupCode, err := h.Storage.GetBackupCode(userID, codeHash)
	if err != nil || backupCode == nil || backupCode.Used {
		return ErrInvalidBackupCode
	}
	return h.Storage.MarkBackupCodeUsed(userID, codeHash)
}

// Disable disables TOTP for the user.
func (h *TOTP) Disable(userID string) error {
	binding, err := h.Storage.GetBinding(userID)
	if err != nil || binding == nil {
		return ErrTOTPNotSetup
	}
	binding.Enabled = false
	binding.UpdatedAt = time.Now()
	return h.Storage.SaveBinding(binding)
}

// StatusResult holds TOTP status for a user.
type StatusResult struct {
	Enabled     bool `json:"enabled"`
	BackupCodes int  `json:"backupCodes"`
	HasBinding  bool `json:"hasBinding"`
}

// Status returns the TOTP status for a user.
func (h *TOTP) Status(userID string) (*StatusResult, error) {
	binding, err := h.Storage.GetBinding(userID)
	if err != nil {
		return nil, err
	}
	enabled := binding != nil && binding.Enabled
	backupCount, _ := h.Storage.CountUnusedBackupCodes(userID)
	return &StatusResult{
		Enabled:     enabled,
		BackupCodes: backupCount,
		HasBinding:  binding != nil,
	}, nil
}

// RegenerateBackupCodes generates new backup codes for an enabled user.
func (h *TOTP) RegenerateBackupCodes(userID string) ([]string, error) {
	binding, err := h.Storage.GetBinding(userID)
	if err != nil || binding == nil || !binding.Enabled {
		return nil, ErrTOTPNotEnabled
	}

	backupCodes, err := GenerateBackupCodes(10)
	if err != nil {
		return nil, err
	}

	codeHashes := make([]string, len(backupCodes))
	for i, code := range backupCodes {
		codeHashes[i] = HashBackupCode(code)
	}

	if err := h.Storage.SaveBackupCodes(userID, codeHashes); err != nil {
		return nil, err
	}

	return backupCodes, nil
}
