package totp

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func TestGenerateMasterKey(t *testing.T) {
	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey() error = %v", err)
	}
	if len(key) != 32 {
		t.Errorf("GenerateMasterKey() key length = %d, want 32", len(key))
	}

	key2, _ := GenerateMasterKey()
	if string(key) == string(key2) {
		t.Error("GenerateMasterKey() returned identical keys")
	}
}

func TestEncryptDecryptSecret(t *testing.T) {
	masterKey, _ := GenerateMasterKey()
	plaintext := []byte("JBSWY3DPEHPK3PXP")

	ciphertext, err := EncryptSecret(plaintext, masterKey)
	if err != nil {
		t.Fatalf("EncryptSecret() error = %v", err)
	}
	if ciphertext == "" {
		t.Error("EncryptSecret() returned empty ciphertext")
	}

	decoded, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		t.Fatalf("ciphertext is not valid base64: %v", err)
	}
	if len(decoded) < 24 {
		t.Errorf("decoded ciphertext too short: %d bytes", len(decoded))
	}

	decrypted, err := DecryptSecret(ciphertext, masterKey)
	if err != nil {
		t.Fatalf("DecryptSecret() error = %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Errorf("DecryptSecret() = %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptSecretInvalidKeySize(t *testing.T) {
	_, err := EncryptSecret([]byte("test"), []byte("short"))
	if err == nil {
		t.Error("EncryptSecret() expected error for short key")
	}
	if !strings.Contains(err.Error(), "32 bytes") {
		t.Errorf("EncryptSecret() error = %v, want 32 bytes message", err)
	}
}

func TestDecryptSecretInvalidKeySize(t *testing.T) {
	_, err := DecryptSecret("sometext", []byte("short"))
	if err == nil {
		t.Error("DecryptSecret() expected error for short key")
	}
}

func TestDecryptSecretWrongKey(t *testing.T) {
	key1, _ := GenerateMasterKey()
	key2, _ := GenerateMasterKey()

	ciphertext, _ := EncryptSecret([]byte("secret"), key1)
	_, err := DecryptSecret(ciphertext, key2)
	if err == nil {
		t.Error("DecryptSecret() expected error with wrong key")
	}
}

func TestDecryptSecretInvalidBase64(t *testing.T) {
	key, _ := GenerateMasterKey()
	_, err := DecryptSecret("!!!invalid-base64!!!", key)
	if err == nil {
		t.Error("DecryptSecret() expected error for invalid base64")
	}
}

func TestDecryptSecretTooShort(t *testing.T) {
	key, _ := GenerateMasterKey()
	short := base64.StdEncoding.EncodeToString([]byte("tiny"))
	_, err := DecryptSecret(short, key)
	if err == nil {
		t.Error("DecryptSecret() expected error for too-short ciphertext")
	}
}

func TestEncryptProducesDifferentCiphertexts(t *testing.T) {
	key, _ := GenerateMasterKey()
	plaintext := []byte("same-plaintext")

	ct1, _ := EncryptSecret(plaintext, key)
	ct2, _ := EncryptSecret(plaintext, key)
	if ct1 == ct2 {
		t.Error("EncryptSecret() produced identical ciphertexts (nonce reuse?)")
	}
}

func TestGenerateSecret(t *testing.T) {
	secret, err := GenerateSecret("user@example.com", "TestApp")
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}
	if secret == "" {
		t.Error("GenerateSecret() returned empty secret")
	}
	if len(secret) < 16 {
		t.Errorf("GenerateSecret() secret too short: %q", secret)
	}
}

func TestGenerateOTPAuthURI(t *testing.T) {
	uri := GenerateOTPAuthURI("JBSWY3DPEHPK3PXP", "user@example.com", "TestApp")
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Errorf("GenerateOTPAuthURI() = %q, want otpauth://totp/ prefix", uri)
	}
	if !strings.Contains(uri, "secret=JBSWY3DPEHPK3PXP") {
		t.Errorf("GenerateOTPAuthURI() missing secret in URI: %q", uri)
	}
	if !strings.Contains(uri, "issuer=TestApp") {
		t.Errorf("GenerateOTPAuthURI() missing issuer in URI: %q", uri)
	}
}

func TestGenerateQRCode(t *testing.T) {
	uri := GenerateOTPAuthURI("JBSWY3DPEHPK3PXP", "user@example.com", "TestApp")
	qr, err := GenerateQRCode(uri)
	if err != nil {
		t.Fatalf("GenerateQRCode() error = %v", err)
	}
	if !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Errorf("GenerateQRCode() = %q, want data:image/png;base64, prefix", qr[:30])
	}
	b64Data := strings.TrimPrefix(qr, "data:image/png;base64,")
	decoded, err := base64.StdEncoding.DecodeString(b64Data)
	if err != nil {
		t.Fatalf("QR code base64 decode error = %v", err)
	}
	if len(decoded) == 0 {
		t.Error("GenerateQRCode() produced empty PNG data")
	}
}

func TestVerifyTOTPValidCode(t *testing.T) {
	secret, err := GenerateSecret("user@example.com", "TestApp")
	if err != nil {
		t.Fatalf("GenerateSecret() error = %v", err)
	}

	code, err := generateTOTPCode(secret)
	if err != nil {
		t.Fatalf("failed to generate TOTP code: %v", err)
	}

	valid, window, err := VerifyTOTP(secret, code)
	if err != nil {
		t.Fatalf("VerifyTOTP() error = %v", err)
	}
	if !valid {
		t.Error("VerifyTOTP() = false for valid code")
	}
	expectedWindow := time.Now().Unix() / 30
	if window != expectedWindow {
		t.Errorf("VerifyTOTP() window = %d, want %d", window, expectedWindow)
	}
}

func TestVerifyTOTPInvalidCode(t *testing.T) {
	secret, _ := GenerateSecret("user@example.com", "TestApp")
	valid, _, _ := VerifyTOTP(secret, "000000")
	if valid {
		t.Error("VerifyTOTP() = true for likely invalid code")
	}
}

func TestVerifyTOTPShortCode(t *testing.T) {
	secret, _ := GenerateSecret("user@example.com", "TestApp")
	valid, window, err := VerifyTOTP(secret, "12345")
	if err != nil {
		t.Fatalf("VerifyTOTP() error = %v", err)
	}
	if valid {
		t.Error("VerifyTOTP() = true for 5-digit code")
	}
	if window != 0 {
		t.Errorf("VerifyTOTP() window = %d for invalid code, want 0", window)
	}
}

func TestCalculateTimeWindow(t *testing.T) {
	now := time.Now()
	window := CalculateTimeWindow(now)
	expected := now.Unix() / 30
	if window != expected {
		t.Errorf("CalculateTimeWindow() = %d, want %d", window, expected)
	}
}

func generateTOTPCode(secret string) (string, error) {
	return totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
}
