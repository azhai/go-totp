package totp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/nacl/secretbox"
)

func GenerateMasterKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate master key: %w", err)
	}
	return key, nil
}

func EncryptSecret(plaintext []byte, masterKey []byte) (string, error) {
	if len(masterKey) != 32 {
		return "", fmt.Errorf("master key must be 32 bytes")
	}

	var key [32]byte
	copy(key[:], masterKey)

	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := secretbox.Seal(nil, plaintext, &nonce, &key)

	combined := append(nonce[:], ciphertext...)
	return base64.StdEncoding.EncodeToString(combined), nil
}

func DecryptSecret(ciphertextB64 string, masterKey []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes")
	}

	combined, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext: %w", err)
	}

	if len(combined) < 24 {
		return nil, fmt.Errorf("ciphertext too short")
	}

	var key [32]byte
	copy(key[:], masterKey)

	var nonce [24]byte
	copy(nonce[:], combined[:24])

	plaintext, ok := secretbox.Open(nil, combined[24:], &nonce, &key)
	if !ok {
		return nil, fmt.Errorf("failed to decrypt: invalid key or corrupted ciphertext")
	}

	return plaintext, nil
}

func GenerateSecret(email string, issuer string) (string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: email,
	})
	if err != nil {
		return "", fmt.Errorf("failed to generate secret: %w", err)
	}
	return key.Secret(), nil
}

func GenerateOTPAuthURI(secret string, email string, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s", issuer, email, secret, issuer)
}

func GenerateQRCode(otpauthURI string) (string, error) {
	png, err := qrcode.Encode(otpauthURI, qrcode.Medium, 256)
	if err != nil {
		return "", fmt.Errorf("failed to generate QR code: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString("data:image/png;base64,")
	encoder := base64.NewEncoder(base64.StdEncoding, &buf)
	encoder.Write(png)
	encoder.Close()

	return buf.String(), nil
}

func VerifyTOTP(secret string, code string) (bool, int64, error) {
	if len(code) != 6 {
		return false, 0, nil
	}

	valid, err := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return false, 0, err
	}

	if valid {
		window := time.Now().Unix() / 30
		return true, window, nil
	}

	return false, 0, nil
}

func CalculateTimeWindow(t time.Time) int64 {
	return t.Unix() / 30
}
