package models

import (
	"time"

	"github.com/azhai/goent"
)

type TOTPSchema struct {
	AuditLog   *goent.Table[AuditLog]
	BackupCode *goent.Table[BackupCode]
	Binding    *goent.Table[Binding]
	Setting    *goent.Table[Setting]
	UsedCode   *goent.Table[UsedCode]
}

// Setting holds deployment-level TOTP configuration in the same SQLite file as
// the bindings (currently the master key used to encrypt secrets at rest).
// Keeping it here means no 2FA data has to live in the game database.
type Setting struct {
	K string `goe:"pk;not_incr"`
	V string `goe:"not_null"`
}

func (*Setting) TableName() string {
	return "totp_settings"
}

type Binding struct {
	UserID         string     `goe:"pk"`
	SecretEnc      string     `goe:"not_null"`
	Enabled        bool       `goe:"default:false"`
	FailedAttempts int        `goe:"default:0"`
	LockedUntil    *time.Time `goe:"nullable"`
	CreatedAt      time.Time  `goe:"not_null"`
	UpdatedAt      time.Time  `goe:"not_null"`
}

func (*Binding) TableName() string {
	return "totp_bindings"
}

type BackupCode struct {
	ID        int64      `goe:"pk"`
	UserID    string     `goe:"not_null"`
	CodeHash  string     `goe:"not_null"`
	Used      bool       `goe:"default:false"`
	CreatedAt time.Time  `goe:"not_null"`
	UsedAt    *time.Time `goe:"nullable"`
}

func (*BackupCode) TableName() string {
	return "totp_backup_codes"
}

type UsedCode struct {
	ID         int64     `goe:"pk"`
	UserID     string    `goe:"not_null"`
	TimeWindow int64     `goe:"not_null"`
	Code       string    `goe:"not_null"`
	UsedAt     time.Time `goe:"not_null"`
}

func (*UsedCode) TableName() string {
	return "totp_used_codes"
}

type AuditLog struct {
	ID        int64     `goe:"pk"`
	UserID    string    `goe:"not_null"`
	Action    string    `goe:"not_null"`
	Details   string    `goe:"nullable"`
	Timestamp time.Time `goe:"not_null"`
	IPAddress string    `goe:"nullable"`
}

func (*AuditLog) TableName() string {
	return "totp_audit_logs"
}
