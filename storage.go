package totp

import (
	"fmt"
	"time"

	"github.com/azhai/go-totp/models"
	"github.com/azhai/goent"
)

type Storage struct {
	db *models.Database
}

func InitDB(dbPath string) (*Storage, error) {
	db, err := models.OpenDB(dbPath)
	if err != nil {
		return nil, err
	}
	return &Storage{db: db}, nil
}

// Close releases the connection this Storage owns. models keeps a package-level
// handle for its convenience helpers; only clear that one when it is the same
// database, otherwise a second Storage (tests, or a second TOTP instance in the
// same process) would close a handle that still belongs to someone else.
func (s *Storage) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if models.GetDB() == s.db {
		models.CloseDB()
		return nil
	}
	return goent.Close(s.db)
}

func (s *Storage) SaveBinding(binding *models.Binding) error {
	existing, err := s.GetBinding(binding.UserID)
	if err != nil {
		return err
	}
	if existing == nil {
		return s.db.Binding.Insert().One(binding)
	}
	filter := goent.Equals(s.db.Binding.Field("user_id"), binding.UserID)
	return s.db.Binding.Update().Filter(filter).Set(
		goent.Pair{Key: "secret_enc", Value: binding.SecretEnc},
		goent.Pair{Key: "enabled", Value: binding.Enabled},
		goent.Pair{Key: "failed_attempts", Value: binding.FailedAttempts},
		goent.Pair{Key: "locked_until", Value: binding.LockedUntil},
		goent.Pair{Key: "updated_at", Value: binding.UpdatedAt},
	).Exec()
}

func (s *Storage) GetBinding(userID string) (*models.Binding, error) {
	filter := goent.Equals(s.db.Binding.Field("user_id"), userID)
	result, err := s.db.Binding.Select().Filter(filter).One()
	if err != nil {
		if isNoRowsError(err) {
			return nil, nil
		}
		return nil, err
	}
	return result, nil
}

func (s *Storage) UpdateFailedAttempts(userID string, attempts int, lockedUntil *time.Time) error {
	filter := goent.Equals(s.db.Binding.Field("user_id"), userID)
	return s.db.Binding.Update().Filter(filter).Set(
		goent.Pair{Key: "failed_attempts", Value: attempts},
		goent.Pair{Key: "locked_until", Value: lockedUntil},
		goent.Pair{Key: "updated_at", Value: time.Now()},
	).Exec()
}

func (s *Storage) SaveBackupCodes(userID string, codeHashes []string) error {
	filter := goent.Equals(s.db.BackupCode.Field("user_id"), userID)
	if err := s.db.BackupCode.Delete().Filter(filter).Exec(); err != nil {
		return err
	}

	now := time.Now()
	codes := make([]*models.BackupCode, len(codeHashes))
	for i, hash := range codeHashes {
		codes[i] = &models.BackupCode{
			UserID:    userID,
			CodeHash:  hash,
			Used:      false,
			CreatedAt: now,
		}
	}
	return s.db.BackupCode.Insert().All(false, codes)
}

func (s *Storage) GetBackupCode(userID string, codeHash string) (*models.BackupCode, error) {
	filter := goent.And(
		goent.Equals(s.db.BackupCode.Field("user_id"), userID),
		goent.Equals(s.db.BackupCode.Field("code_hash"), codeHash),
	)
	result, err := s.db.BackupCode.Select().Filter(filter).One()
	if err != nil {
		if isNoRowsError(err) {
			return nil, nil
		}
		return nil, err
	}
	return result, nil
}

func (s *Storage) MarkBackupCodeUsed(userID string, codeHash string) error {
	filter := goent.And(
		goent.Equals(s.db.BackupCode.Field("user_id"), userID),
		goent.Equals(s.db.BackupCode.Field("code_hash"), codeHash),
	)
	return s.db.BackupCode.Update().Filter(filter).Set(
		goent.Pair{Key: "used", Value: true},
		goent.Pair{Key: "used_at", Value: time.Now()},
	).Exec()
}

func (s *Storage) CountUnusedBackupCodes(userID string) (int, error) {
	filter := goent.And(
		goent.Equals(s.db.BackupCode.Field("user_id"), userID),
		goent.Equals(s.db.BackupCode.Field("used"), false),
	)
	count, err := s.db.BackupCode.Filter(filter).Count("*")
	if err != nil {
		return 0, err
	}
	return int(count), nil
}

func (s *Storage) SaveUsedCode(userID string, timeWindow int64, code string) error {
	record := &models.UsedCode{
		UserID:     userID,
		TimeWindow: timeWindow,
		Code:       code,
		UsedAt:     time.Now(),
	}
	return s.db.UsedCode.Insert().One(record)
}

func (s *Storage) IsCodeUsed(userID string, timeWindow int64, code string) (bool, error) {
	filter := goent.And(
		goent.Equals(s.db.UsedCode.Field("user_id"), userID),
		goent.Equals(s.db.UsedCode.Field("time_window"), timeWindow),
		goent.Equals(s.db.UsedCode.Field("code"), code),
	)
	count, err := s.db.UsedCode.Filter(filter).Count("*")
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Storage) CleanExpiredUsedCodes() error {
	cutoff := time.Now().Add(-90 * time.Second)
	filter := goent.Less(s.db.UsedCode.Field("used_at"), cutoff)
	return s.db.UsedCode.Delete().Filter(filter).Exec()
}

func (s *Storage) SaveAuditLog(log *models.AuditLog) error {
	return s.db.AuditLog.Insert().One(log)
}

// GetSetting reads one deployment-level setting from the TOTP database.
// An absent key is not an error: callers generate and store a value instead.
func (s *Storage) GetSetting(name string) (string, error) {
	row, err := s.db.Setting.Select().Where("k = ?", name).One()
	if err != nil {
		if isNoRowsError(err) {
			return "", nil
		}
		return "", err
	}
	return row.V, nil
}

// PutSetting stores one deployment-level setting in the TOTP database.
func (s *Storage) PutSetting(name, value string) error {
	return s.db.Upsert("totp_settings",
		[]string{"k", "v"}, []string{"k"}, name, value)
}

func isNoRowsError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return msg == "no rows in result set" || msg == "sql: no rows in result set"
}

func init() {
	_ = fmt.Sprintf
}
