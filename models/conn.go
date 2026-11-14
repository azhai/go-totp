package models

import (
	"fmt"

	"github.com/azhai/goent"
	"github.com/azhai/goent/drivers"
	"github.com/azhai/goent/drivers/sqlite"
)

type Database struct {
	TOTPSchema
	*goent.DB
}

var db *Database

func GetDB() *Database {
	return db
}

func CloseDB() {
	if db != nil {
		_ = goent.Close(db)
		db = nil
	}
}

func OpenDB(dbPath string) (*Database, error) {
	drv := sqlite.OpenDSN(dbPath)
	db, err := goent.Open[Database](drv)
	if err != nil {
		return nil, fmt.Errorf("failed to connect TOTP database: %w", err)
	}
	if err = goent.AutoMigrate(db); err != nil {
		return nil, fmt.Errorf("failed to migrate TOTP database: %w", err)
	}
	return db, nil
}

func OpenDBWithConfig(cfg drivers.DatabaseConfig) (*Database, error) {
	drv, err := drivers.Connect(cfg)
	if err != nil {
		return nil, err
	}
	db, err = goent.Open[Database](drv)
	if err != nil {
		return nil, fmt.Errorf("failed to connect TOTP database: %w", err)
	}
	if err = goent.AutoMigrate(db); err != nil {
		return nil, fmt.Errorf("failed to migrate TOTP database: %w", err)
	}
	return db, nil
}
