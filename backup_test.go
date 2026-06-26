package totp

import (
	"strings"
	"testing"
)

func TestGenerateBackupCodes(t *testing.T) {
	codes, err := GenerateBackupCodes(10)
	if err != nil {
		t.Fatalf("GenerateBackupCodes() error = %v", err)
	}
	if len(codes) != 10 {
		t.Errorf("GenerateBackupCodes() count = %d, want 10", len(codes))
	}

	seen := make(map[string]bool)
	for _, code := range codes {
		if seen[code] {
			t.Errorf("GenerateBackupCodes() duplicate code: %s", code)
		}
		seen[code] = true

		if len(code) != 9 {
			t.Errorf("GenerateBackupCodes() code = %q, want 9 chars (XXXX-XXXX)", code)
		}
		parts := strings.Split(code, "-")
		if len(parts) != 2 {
			t.Errorf("GenerateBackupCodes() code = %q, want XXXX-XXXX format", code)
		}
		if len(parts[0]) != 4 || len(parts[1]) != 4 {
			t.Errorf("GenerateBackupCodes() code = %q, each part should be 4 chars", code)
		}
	}
}

func TestGenerateBackupCodesZero(t *testing.T) {
	codes, err := GenerateBackupCodes(0)
	if err != nil {
		t.Fatalf("GenerateBackupCodes(0) error = %v", err)
	}
	if len(codes) != 0 {
		t.Errorf("GenerateBackupCodes(0) count = %d, want 0", len(codes))
	}
}

func TestHashBackupCode(t *testing.T) {
	code := "ABCD-1234"
	hash1 := HashBackupCode(code)
	hash2 := HashBackupCode(code)
	if hash1 != hash2 {
		t.Error("HashBackupCode() not deterministic")
	}
	if len(hash1) != 64 {
		t.Errorf("HashBackupCode() hash length = %d, want 64 (SHA256 hex)", len(hash1))
	}
}

func TestHashBackupCodeNormalization(t *testing.T) {
	hashWithDash := HashBackupCode("ABCD-1234")
	hashNoDash := HashBackupCode("ABCD1234")
	hashLower := HashBackupCode("abcd-1234")
	hashLowerNoDash := HashBackupCode("abcd1234")

	if hashWithDash != hashNoDash {
		t.Error("HashBackupCode() dash normalization failed")
	}
	if hashWithDash != hashLower {
		t.Error("HashBackupCode() case normalization failed")
	}
	if hashWithDash != hashLowerNoDash {
		t.Error("HashBackupCode() combined normalization failed")
	}
}

func TestVerifyBackupCode(t *testing.T) {
	code := "ABCD-1234"
	hash := HashBackupCode(code)

	if !VerifyBackupCode(code, hash) {
		t.Error("VerifyBackupCode() = false for correct code")
	}
	if VerifyBackupCode("XXXX-0000", hash) {
		t.Error("VerifyBackupCode() = true for wrong code")
	}
}

func TestVerifyBackupCodeNormalization(t *testing.T) {
	hash := HashBackupCode("ABCD-1234")

	if !VerifyBackupCode("abcd-1234", hash) {
		t.Error("VerifyBackupCode() failed with lowercase code")
	}
	if !VerifyBackupCode("ABCD1234", hash) {
		t.Error("VerifyBackupCode() failed without dash")
	}
	if !VerifyBackupCode("abcd1234", hash) {
		t.Error("VerifyBackupCode() failed with lowercase and no dash")
	}
}
