package models

import (
	"time"

	"github.com/azhai/goent"
)

func (t *Binding) GetID() int64 {
	return 0
}

func (t *Binding) SetID(int64) {}

func (t *Binding) UpdatePairs() []goent.Pair {
	return []goent.Pair{
		{Key: "secret_enc", Value: t.SecretEnc},
		{Key: "enabled", Value: t.Enabled},
		{Key: "failed_attempts", Value: t.FailedAttempts},
		{Key: "locked_until", Value: t.LockedUntil},
		{Key: "created_at", Value: t.CreatedAt},
		{Key: "updated_at", Value: t.UpdatedAt},
	}
}

func (t *Binding) ScanDest() []any {
	return []any{
		&t.UserID,
		&t.SecretEnc,
		&t.Enabled,
		&t.FailedAttempts,
		&t.LockedUntil,
		&t.CreatedAt,
		&t.UpdatedAt,
	}
}

func FetchTOTPBinding() goent.FetchFunc {
	return func(target any) []any {
		return target.(*Binding).ScanDest()
	}
}

func (t *BackupCode) GetID() int64 {
	return t.ID
}

func (t *BackupCode) SetID(id int64) {
	t.ID = id
}

func (t *BackupCode) UpdatePairs() []goent.Pair {
	return []goent.Pair{
		{Key: "user_id", Value: t.UserID},
		{Key: "code_hash", Value: t.CodeHash},
		{Key: "used", Value: t.Used},
		{Key: "created_at", Value: t.CreatedAt},
		{Key: "used_at", Value: t.UsedAt},
	}
}

func (t *BackupCode) ScanDest() []any {
	return []any{
		&t.ID,
		&t.UserID,
		&t.CodeHash,
		&t.Used,
		&t.CreatedAt,
		&t.UsedAt,
	}
}

func FetchBackupCode() goent.FetchFunc {
	return func(target any) []any {
		return target.(*BackupCode).ScanDest()
	}
}

func (t *Setting) GetID() int64 { return 0 }

func (t *Setting) SetID(int64) {}

func (t *Setting) UpdatePairs() []goent.Pair {
	return []goent.Pair{{Key: "v", Value: t.V}}
}

func (t *Setting) ScanDest() []any {
	return []any{&t.K, &t.V}
}

func FetchSetting() goent.FetchFunc {
	return func(target any) []any {
		return target.(*Setting).ScanDest()
	}
}

func (t *UsedCode) GetID() int64 {
	return t.ID
}

func (t *UsedCode) SetID(id int64) {
	t.ID = id
}

func (t *UsedCode) UpdatePairs() []goent.Pair {
	return []goent.Pair{
		{Key: "user_id", Value: t.UserID},
		{Key: "time_window", Value: t.TimeWindow},
		{Key: "code", Value: t.Code},
		{Key: "used_at", Value: t.UsedAt},
	}
}

func (t *UsedCode) ScanDest() []any {
	return []any{
		&t.ID,
		&t.UserID,
		&t.TimeWindow,
		&t.Code,
		&t.UsedAt,
	}
}

func FetchUsedTOTPCode() goent.FetchFunc {
	return func(target any) []any {
		return target.(*UsedCode).ScanDest()
	}
}

func (t *AuditLog) GetID() int64 {
	return t.ID
}

func (t *AuditLog) SetID(id int64) {
	t.ID = id
}

func (t *AuditLog) UpdatePairs() []goent.Pair {
	return []goent.Pair{
		{Key: "user_id", Value: t.UserID},
		{Key: "action", Value: t.Action},
		{Key: "details", Value: t.Details},
		{Key: "timestamp", Value: t.Timestamp},
		{Key: "ip_address", Value: t.IPAddress},
	}
}

func (t *AuditLog) ScanDest() []any {
	return []any{
		&t.ID,
		&t.UserID,
		&t.Action,
		&t.Details,
		&t.Timestamp,
		&t.IPAddress,
	}
}

func FetchAuditLog() goent.FetchFunc {
	return func(target any) []any {
		return target.(*AuditLog).ScanDest()
	}
}

var _ = time.Time{}
