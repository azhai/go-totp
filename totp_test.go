package totp

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func setupTestTOTP(t *testing.T) (*TOTP, func()) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "totp_test.db")
	storage, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB() error = %v", err)
	}
	masterKey, _ := GenerateMasterKey()
	h := NewTOTP(storage, masterKey, "TestApp")
	return h, func() {
		storage.Close()
	}
}

func TestNewTOTP(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	if !h.IsEnabled() {
		t.Error("NewTOTP() instance not enabled")
	}
	if h.Issuer() != "TestApp" {
		t.Errorf("Issuer() = %q, want %q", h.Issuer(), "TestApp")
	}
}

func TestNewTOTPIsEnabledNil(t *testing.T) {
	h := &TOTP{}
	if h.IsEnabled() {
		t.Error("TOTP with nil Storage should not be enabled")
	}
}

func TestNewTOTPFromOptionsDisabled(t *testing.T) {
	opts := Options{Enable: false}
	h := NewTOTPFromOptions(opts)
	if h != nil {
		t.Error("NewTOTPFromOptions() should return nil when disabled")
	}
}

func TestNewTOTPFromOptionsEmptySecret(t *testing.T) {
	opts := Options{Enable: true, Secret: ""}
	h := NewTOTPFromOptions(opts)
	if h != nil {
		t.Error("NewTOTPFromOptions() should return nil with empty secret")
	}
}

func TestNewTOTPFromOptionsInvalidSecret(t *testing.T) {
	opts := Options{Enable: true, Secret: "not-hex"}
	h := NewTOTPFromOptions(opts)
	if h != nil {
		t.Error("NewTOTPFromOptions() should return nil with invalid secret")
	}
}

func TestNewTOTPFromOptionsShortSecret(t *testing.T) {
	opts := Options{Enable: true, Secret: hex.EncodeToString([]byte("short"))}
	h := NewTOTPFromOptions(opts)
	if h != nil {
		t.Error("NewTOTPFromOptions() should return nil with short secret")
	}
}

func TestNewTOTPFromOptionsValid(t *testing.T) {
	masterKey, _ := GenerateMasterKey()
	dbPath := filepath.Join(t.TempDir(), "totp_opts_test.db")
	opts := Options{
		Enable: true,
		Secret: hex.EncodeToString(masterKey),
		DBPath: dbPath,
		Issuer: "TestApp",
	}
	h := NewTOTPFromOptions(opts)
	if h == nil {
		t.Fatal("NewTOTPFromOptions() returned nil for valid options")
	}
	if !h.IsEnabled() {
		t.Error("NewTOTPFromOptions() instance not enabled")
	}
	h.Close()
}

func TestNewTOTPFromOptionsDefaultDBPath(t *testing.T) {
	masterKey, _ := GenerateMasterKey()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "db")
	opts := Options{
		Enable: true,
		Secret: hex.EncodeToString(masterKey),
		DBPath: dbPath,
		Issuer: "TestApp",
	}
	h := NewTOTPFromOptions(opts)
	if h == nil {
		t.Fatal("NewTOTPFromOptions() returned nil")
	}
	h.Close()
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		t.Error("NewTOTPFromOptions() did not create DB file")
	}
}

func TestSetupTOTP(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, err := h.SetupTOTP("user1")
	if err != nil {
		t.Fatalf("SetupTOTP() error = %v", err)
	}
	if result.Secret == "" {
		t.Error("SetupTOTP() returned empty secret")
	}
	if result.QRCode == "" {
		t.Error("SetupTOTP() returned empty QR code")
	}
	if len(result.BackupCodes) != 10 {
		t.Errorf("SetupTOTP() returned %d backup codes, want 10", len(result.BackupCodes))
	}
}

func TestSetupTOTPAndVerifySetup(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, err := h.SetupTOTP("user2")
	if err != nil {
		t.Fatalf("SetupTOTP() error = %v", err)
	}

	code, err := totp.GenerateCodeCustom(result.Secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateCodeCustom() error = %v", err)
	}

	if err := h.VerifySetup("user2", code); err != nil {
		t.Fatalf("VerifySetup() error = %v", err)
	}

	status, _ := h.Status("user2")
	if !status.Enabled {
		t.Error("VerifySetup() did not enable TOTP")
	}
}

func TestVerifySetupInvalidCode(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	h.SetupTOTP("user3")
	err := h.VerifySetup("user3", "000000")
	if err != ErrInvalidCode {
		t.Errorf("VerifySetup() error = %v, want ErrInvalidCode", err)
	}
}

func TestVerifySetupNotSetup(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	err := h.VerifySetup("nonexistent", "000000")
	if err != ErrTOTPNotSetup {
		t.Errorf("VerifySetup() error = %v, want ErrTOTPNotSetup", err)
	}
}

func setupEnabledTOTP(t *testing.T, h *TOTP, userID string) string {
	t.Helper()
	result, err := h.SetupTOTP(userID)
	if err != nil {
		t.Fatalf("SetupTOTP() error = %v", err)
	}
	code, err := totp.GenerateCodeCustom(result.Secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateCodeCustom() error = %v", err)
	}
	if err := h.VerifySetup(userID, code); err != nil {
		t.Fatalf("VerifySetup() error = %v", err)
	}
	return result.Secret
}

func TestVerifyValid(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	secret := setupEnabledTOTP(t, h, "user4")

	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateCodeCustom() error = %v", err)
	}

	if err := h.Verify("user4", code); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestVerifyInvalidCode(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	setupEnabledTOTP(t, h, "user5")

	err := h.Verify("user5", "000000")
	if err != ErrInvalidCode {
		t.Errorf("Verify() error = %v, want ErrInvalidCode", err)
	}
}

func TestVerifyNotEnabled(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	h.SetupTOTP("user6")
	err := h.Verify("user6", "000000")
	if err != ErrTOTPNotEnabled {
		t.Errorf("Verify() error = %v, want ErrTOTPNotEnabled", err)
	}
}

func TestVerifyCodeReplay(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	secret := setupEnabledTOTP(t, h, "user7")

	code, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateCodeCustom() error = %v", err)
	}

	if err := h.Verify("user7", code); err != nil {
		t.Fatalf("first Verify() error = %v", err)
	}

	err = h.Verify("user7", code)
	if err != ErrCodeAlreadyUsed {
		t.Errorf("second Verify() error = %v, want ErrCodeAlreadyUsed", err)
	}
}

func TestVerifyAccountLockout(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	setupEnabledTOTP(t, h, "user8")

	for i := 0; i < 5; i++ {
		h.Verify("user8", "000000")
	}

	err := h.Verify("user8", "000000")
	if err != ErrAccountLocked {
		t.Errorf("Verify() after lockout error = %v, want ErrAccountLocked", err)
	}
}

func TestVerifyBackupValid(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, _ := h.SetupTOTP("user9")
	code, _ := totp.GenerateCodeCustom(result.Secret, time.Now(), totp.ValidateOpts{
		Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	h.VerifySetup("user9", code)

	if err := h.VerifyBackup("user9", result.BackupCodes[0]); err != nil {
		t.Fatalf("VerifyBackup() error = %v", err)
	}
}

func TestVerifyBackupAlreadyUsed(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, _ := h.SetupTOTP("user10")
	code, _ := totp.GenerateCodeCustom(result.Secret, time.Now(), totp.ValidateOpts{
		Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	h.VerifySetup("user10", code)

	h.VerifyBackup("user10", result.BackupCodes[0])
	err := h.VerifyBackup("user10", result.BackupCodes[0])
	if err != ErrInvalidBackupCode {
		t.Errorf("VerifyBackup() reused code error = %v, want ErrInvalidBackupCode", err)
	}
}

func TestVerifyBackupInvalidCode(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	setupEnabledTOTP(t, h, "user11")

	err := h.VerifyBackup("user11", "XXXX-0000")
	if err != ErrInvalidBackupCode {
		t.Errorf("VerifyBackup() error = %v, want ErrInvalidBackupCode", err)
	}
}

func TestDisable(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	setupEnabledTOTP(t, h, "user12")

	if err := h.Disable("user12"); err != nil {
		t.Fatalf("Disable() error = %v", err)
	}

	status, _ := h.Status("user12")
	if status.Enabled {
		t.Error("Disable() did not disable TOTP")
	}
}

func TestDisableNotSetup(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	err := h.Disable("nonexistent")
	if err != ErrTOTPNotSetup {
		t.Errorf("Disable() error = %v, want ErrTOTPNotSetup", err)
	}
}

func TestStatus(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	status, err := h.Status("user13")
	if err != nil {
		t.Fatalf("Status() for nonexistent error = %v", err)
	}
	if status.Enabled {
		t.Error("Status() should show not enabled for nonexistent user")
	}
	if status.HasBinding {
		t.Error("Status() should show no binding for nonexistent user")
	}

	h.SetupTOTP("user13")
	status, _ = h.Status("user13")
	if status.HasBinding != true {
		t.Error("Status() should show binding after setup")
	}
	if status.Enabled {
		t.Error("Status() should show not enabled before VerifySetup")
	}
	if status.BackupCodes != 10 {
		t.Errorf("Status() backupCodes = %d, want 10", status.BackupCodes)
	}
}

func TestRegenerateBackupCodes(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, _ := h.SetupTOTP("user14")
	code, _ := totp.GenerateCodeCustom(result.Secret, time.Now(), totp.ValidateOpts{
		Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
	})
	h.VerifySetup("user14", code)

	newCodes, err := h.RegenerateBackupCodes("user14")
	if err != nil {
		t.Fatalf("RegenerateBackupCodes() error = %v", err)
	}
	if len(newCodes) != 10 {
		t.Errorf("RegenerateBackupCodes() count = %d, want 10", len(newCodes))
	}

	status, _ := h.Status("user14")
	if status.BackupCodes != 10 {
		t.Errorf("Status() backupCodes after regenerate = %d, want 10", status.BackupCodes)
	}
}

func TestRegenerateBackupCodesNotEnabled(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	h.SetupTOTP("user15")
	_, err := h.RegenerateBackupCodes("user15")
	if err != ErrTOTPNotEnabled {
		t.Errorf("RegenerateBackupCodes() error = %v, want ErrTOTPNotEnabled", err)
	}
}

func TestDecrypt(t *testing.T) {
	h, cleanup := setupTestTOTP(t)
	defer cleanup()

	result, _ := h.SetupTOTP("user16")
	binding, err := h.Storage.GetBinding("user16")
	if err != nil {
		t.Fatalf("GetBinding() error = %v", err)
	}

	decrypted, err := h.Decrypt(binding)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	if string(decrypted) != result.Secret {
		t.Errorf("Decrypt() = %q, want %q", decrypted, result.Secret)
	}
}
