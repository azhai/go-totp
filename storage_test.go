package totp

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/azhai/go-totp/models"
)

func setupTestStorage(t *testing.T) (*Storage, func()) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "storage_test.db")
	storage, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB() error = %v", err)
	}
	return storage, func() {
		storage.Close()
	}
}

func TestInitDB(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	if storage == nil {
		t.Fatal("InitDB() returned nil storage")
	}
	if storage.db == nil {
		t.Fatal("InitDB() storage has nil db")
	}
}

func TestSaveAndGetBinding(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	binding := &models.Binding{
		UserID:    "user1",
		SecretEnc: "encrypted-secret",
		Enabled:   false,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	if err := storage.SaveBinding(binding); err != nil {
		t.Fatalf("SaveBinding() error = %v", err)
	}

	got, err := storage.GetBinding("user1")
	if err != nil {
		t.Fatalf("GetBinding() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetBinding() returned nil")
	}
	if got.UserID != "user1" {
		t.Errorf("GetBinding() UserID = %q, want %q", got.UserID, "user1")
	}
	if got.SecretEnc != "encrypted-secret" {
		t.Errorf("GetBinding() SecretEnc = %q, want %q", got.SecretEnc, "encrypted-secret")
	}
	if got.Enabled {
		t.Error("GetBinding() Enabled = true, want false")
	}
}

func TestGetBindingNotFound(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	got, err := storage.GetBinding("nonexistent")
	if err != nil {
		t.Fatalf("GetBinding() error = %v", err)
	}
	if got != nil {
		t.Error("GetBinding() should return nil for nonexistent user")
	}
}

func TestSaveBindingUpsert(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	binding := &models.Binding{
		UserID:    "user2",
		SecretEnc: "secret-v1",
		Enabled:   false,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	storage.SaveBinding(binding)

	binding.SecretEnc = "secret-v2"
	binding.Enabled = true
	binding.UpdatedAt = time.Now()
	storage.SaveBinding(binding)

	got, _ := storage.GetBinding("user2")
	if got.SecretEnc != "secret-v2" {
		t.Errorf("GetBinding() after upsert SecretEnc = %q, want %q", got.SecretEnc, "secret-v2")
	}
	if !got.Enabled {
		t.Error("GetBinding() after upsert Enabled = false, want true")
	}
}

func TestUpdateFailedAttempts(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	binding := &models.Binding{
		UserID:         "user3",
		SecretEnc:      "secret",
		Enabled:        true,
		FailedAttempts: 0,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	storage.SaveBinding(binding)

	lockedUntil := time.Now().Add(15 * time.Minute)
	if err := storage.UpdateFailedAttempts("user3", 3, &lockedUntil); err != nil {
		t.Fatalf("UpdateFailedAttempts() error = %v", err)
	}

	got, _ := storage.GetBinding("user3")
	if got.FailedAttempts != 3 {
		t.Errorf("FailedAttempts = %d, want 3", got.FailedAttempts)
	}
	if got.LockedUntil == nil {
		t.Error("LockedUntil should not be nil")
	}
}

func TestUpdateFailedAttemptsReset(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	lockedUntil := time.Now().Add(15 * time.Minute)
	binding := &models.Binding{
		UserID:         "user4",
		SecretEnc:      "secret",
		Enabled:        true,
		FailedAttempts: 5,
		LockedUntil:    &lockedUntil,
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
	}
	storage.SaveBinding(binding)

	storage.UpdateFailedAttempts("user4", 0, nil)

	got, _ := storage.GetBinding("user4")
	if got.FailedAttempts != 0 {
		t.Errorf("FailedAttempts = %d, want 0", got.FailedAttempts)
	}
	if got.LockedUntil != nil {
		t.Error("LockedUntil should be nil after reset")
	}
}

func TestSaveAndGetBackupCodes(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	hash1 := HashBackupCode("ABCD-1234")
	hash2 := HashBackupCode("EFGH-5678")
	hashes := []string{hash1, hash2}

	if err := storage.SaveBackupCodes("user5", hashes); err != nil {
		t.Fatalf("SaveBackupCodes() error = %v", err)
	}

	got, err := storage.GetBackupCode("user5", hash1)
	if err != nil {
		t.Fatalf("GetBackupCode() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetBackupCode() returned nil")
	}
	if got.Used {
		t.Error("GetBackupCode() Used = true, want false")
	}
}

func TestGetBackupCodeNotFound(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	got, err := storage.GetBackupCode("nonexistent", "nohash")
	if err != nil {
		t.Fatalf("GetBackupCode() error = %v", err)
	}
	if got != nil {
		t.Error("GetBackupCode() should return nil for nonexistent")
	}
}

func TestMarkBackupCodeUsed(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	hash := HashBackupCode("ABCD-1234")
	storage.SaveBackupCodes("user6", []string{hash})

	if err := storage.MarkBackupCodeUsed("user6", hash); err != nil {
		t.Fatalf("MarkBackupCodeUsed() error = %v", err)
	}

	got, _ := storage.GetBackupCode("user6", hash)
	if !got.Used {
		t.Error("MarkBackupCodeUsed() did not mark code as used")
	}
}

func TestCountUnusedBackupCodes(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	hash1 := HashBackupCode("ABCD-1234")
	hash2 := HashBackupCode("EFGH-5678")
	hash3 := HashBackupCode("IJKL-9012")
	storage.SaveBackupCodes("user7", []string{hash1, hash2, hash3})

	count, err := storage.CountUnusedBackupCodes("user7")
	if err != nil {
		t.Fatalf("CountUnusedBackupCodes() error = %v", err)
	}
	if count != 3 {
		t.Errorf("CountUnusedBackupCodes() = %d, want 3", count)
	}

	storage.MarkBackupCodeUsed("user7", hash1)
	count, _ = storage.CountUnusedBackupCodes("user7")
	if count != 2 {
		t.Errorf("CountUnusedBackupCodes() after use = %d, want 2", count)
	}
}

func TestSaveBackupCodesReplaces(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	hash1 := HashBackupCode("ABCD-1234")
	storage.SaveBackupCodes("user8", []string{hash1})

	hash2 := HashBackupCode("EFGH-5678")
	storage.SaveBackupCodes("user8", []string{hash2})

	got, _ := storage.GetBackupCode("user8", hash1)
	if got != nil {
		t.Error("SaveBackupCodes() should have replaced old codes")
	}

	got2, _ := storage.GetBackupCode("user8", hash2)
	if got2 == nil {
		t.Error("SaveBackupCodes() new code not found")
	}
}

func TestSaveAndIsCodeUsed(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	window := time.Now().Unix() / 30

	used, err := storage.IsCodeUsed("user9", window, "123456")
	if err != nil {
		t.Fatalf("IsCodeUsed() error = %v", err)
	}
	if used {
		t.Error("IsCodeUsed() = true for unused code")
	}

	if err := storage.SaveUsedCode("user9", window, "123456"); err != nil {
		t.Fatalf("SaveUsedCode() error = %v", err)
	}

	used, _ = storage.IsCodeUsed("user9", window, "123456")
	if !used {
		t.Error("IsCodeUsed() = false for used code")
	}
}

func TestIsCodeUsedDifferentWindow(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	window1 := time.Now().Unix() / 30
	window2 := window1 + 1

	storage.SaveUsedCode("user10", window1, "123456")

	used, _ := storage.IsCodeUsed("user10", window2, "123456")
	if used {
		t.Error("IsCodeUsed() should be false for different time window")
	}
}

func TestCleanExpiredUsedCodes(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	oldWindow := (time.Now().Add(-120 * time.Second)).Unix() / 30
	storage.SaveUsedCode("user11", oldWindow, "654321")

	if err := storage.CleanExpiredUsedCodes(); err != nil {
		t.Fatalf("CleanExpiredUsedCodes() error = %v", err)
	}
}

func TestSaveAuditLog(t *testing.T) {
	storage, cleanup := setupTestStorage(t)
	defer cleanup()

	log := &models.AuditLog{
		UserID:    "user12",
		Action:    "verify",
		Details:   "successful verification",
		Timestamp: time.Now(),
		IPAddress: "127.0.0.1",
	}
	if err := storage.SaveAuditLog(log); err != nil {
		t.Fatalf("SaveAuditLog() error = %v", err)
	}
}

func TestIsNoRowsError(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errNoRows1, true},
		{errNoRows2, true},
	}
	for _, tc := range tests {
		if got := isNoRowsError(tc.err); got != tc.want {
			t.Errorf("isNoRowsError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

var errNoRows1 error = errorWithString("no rows in result set")
var errNoRows2 error = errorWithString("sql: no rows in result set")

type errorWithString string

func (e errorWithString) Error() string { return string(e) }
