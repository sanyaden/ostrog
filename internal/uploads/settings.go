// Copyright 2026 The Ostrog Authors
// SPDX-License-Identifier: Apache-2.0

package uploads

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Limits of the restore period an operator may set, in whole days.
const (
	MinGraceDays = 1
	MaxGraceDays = 365
)

const day = 24 * time.Hour

const settingGrace = "grace_days"

// Where the restore period in force comes from.
const (
	SourceSetting       = "setting"       // stored by an operator
	SourceConfiguration = "configuration" // uploads.grace of the configuration file
	SourceDefault       = "default"
)

// Errors of the stored setting.
var (
	ErrGraceRange = fmt.Errorf("the restore period is a whole number of days from %d to %d", MinGraceDays, MaxGraceDays)
	// ErrNoSettings says that the table of settings is missing and could not be created.
	ErrNoSettings = errors.New("the setting cannot be stored: the table upload_settings does not exist and could not be created; start ostrog once as the role that owns the audit table, then grant the service's role SELECT, INSERT, UPDATE and DELETE on upload_settings")
)

// GracePeriod is the restore period in force and where it comes from.
type GracePeriod struct {
	// Seconds is the period in force.
	Seconds int64  `json:"grace_seconds"`
	Source  string `json:"source"`
	// SettingDays is the stored setting; nil when there is none.
	SettingDays *int `json:"setting_days,omitempty"`
	// ConfiguredSeconds is uploads.grace of the configuration file; 0 when it is not set.
	ConfiguredSeconds int64 `json:"configured_seconds,omitempty"`
	DefaultDays       int   `json:"default_days"`
	MinDays           int   `json:"min_days"`
	MaxDays           int   `json:"max_days"`
	// Changed and ChangedBy say when and by whom the stored setting was last set.
	Changed   *time.Time `json:"changed,omitempty"`
	ChangedBy string     `json:"changed_by,omitempty"`
}

// prepareSettings makes the table of settings when it is missing. A role that may not
// create it leaves the service without the stored setting, not without uploads.
func (s *Service) prepareSettings(ctx context.Context) {
	exists := `SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'upload_settings'`
	if s.postgres {
		exists = `SELECT to_regclass('upload_settings') IS NOT NULL`
	}
	if err := s.db.QueryRowContext(ctx, exists).Scan(&s.settings); err != nil || s.settings {
		return
	}
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS upload_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed TEXT NOT NULL, changed_by TEXT NOT NULL)`)
	s.settings = err == nil
}

// stored returns the stored restore period in days, if there is one.
func (s *Service) stored(ctx context.Context) (days int, changed time.Time, by string, ok bool, err error) {
	if !s.settings {
		return 0, time.Time{}, "", false, nil
	}
	var value, at string
	err = s.db.QueryRowContext(ctx, s.q(`SELECT value, changed, changed_by FROM upload_settings WHERE name = ?`), settingGrace).Scan(&value, &at, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, "", false, nil
	}
	if err != nil {
		return 0, time.Time{}, "", false, fmt.Errorf("uploads: %w", err)
	}
	if days, err = strconv.Atoi(value); err != nil || days < MinGraceDays || days > MaxGraceDays {
		return 0, time.Time{}, "", false, fmt.Errorf("uploads: the stored restore period %q is not a number of days from %d to %d", value, MinGraceDays, MaxGraceDays)
	}
	if changed, err = time.Parse(tsLayout, at); err != nil {
		return 0, time.Time{}, "", false, fmt.Errorf("uploads: stored time of the restore period: %w", err)
	}
	return days, changed, by, true, nil
}

// GraceSetting returns the restore period in force: the stored setting, else the
// configuration's value, else the default. Every process reads it from the database,
// so a change made through one of them applies on all.
func (s *Service) GraceSetting(ctx context.Context) (GracePeriod, error) {
	g := GracePeriod{Seconds: int64(DefaultGrace / time.Second), Source: SourceDefault, DefaultDays: int(DefaultGrace / day), MinDays: MinGraceDays, MaxDays: MaxGraceDays}
	if s.Grace > 0 {
		g.Seconds, g.Source, g.ConfiguredSeconds = int64(s.Grace/time.Second), SourceConfiguration, int64(s.Grace/time.Second)
	}
	days, changed, by, ok, err := s.stored(ctx)
	if err != nil {
		return GracePeriod{}, err
	}
	if ok {
		g.Seconds, g.Source, g.SettingDays, g.Changed, g.ChangedBy = int64(days)*int64(day/time.Second), SourceSetting, &days, &changed, by
	}
	return g, nil
}

func (s *Service) note(ctx context.Context, action, by, detail string) error {
	if s.Record == nil {
		return nil
	}
	if err := s.Record(ctx, action, by, "", "allow", detail); err != nil {
		return fmt.Errorf("%w: %w", ErrAudit, err)
	}
	return nil
}

func period(g GracePeriod) string {
	d := time.Duration(g.Seconds) * time.Second
	if d%day == 0 {
		return strconv.Itoa(int(d/day)) + " days"
	}
	return d.String()
}

// SetGrace stores the restore period, in whole days, on behalf of by. The change is on
// record before it is made; when the record cannot be written, nothing changes. Files
// deleted earlier keep the date they have.
func (s *Service) SetGrace(ctx context.Context, by string, days int) (GracePeriod, error) {
	if days < MinGraceDays || days > MaxGraceDays {
		return GracePeriod{}, ErrGraceRange
	}
	if !s.settings {
		return GracePeriod{}, ErrNoSettings
	}
	was, err := s.GraceSetting(ctx)
	if err != nil {
		return GracePeriod{}, err
	}
	if err := s.note(ctx, "uploads.grace_change", by, "from "+period(was)+" ("+was.Source+") to "+strconv.Itoa(days)+" days"); err != nil {
		return GracePeriod{}, err
	}
	now := s.now().UTC().Format(tsLayout)
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE upload_settings SET value = ?, changed = ?, changed_by = ? WHERE name = ?`), strconv.Itoa(days), now, by, settingGrace)
	if err == nil {
		if n, _ := res.RowsAffected(); n == 0 {
			_, err = s.db.ExecContext(ctx, s.q(`INSERT INTO upload_settings (name, value, changed, changed_by) VALUES (?, ?, ?, ?)`), settingGrace, strconv.Itoa(days), now, by)
		}
	}
	if err != nil {
		return GracePeriod{}, fmt.Errorf("uploads: %w", err)
	}
	return s.GraceSetting(ctx)
}

// ResetGrace removes the stored restore period on behalf of by, so the configuration's
// value or the default applies again. The removal is on record before it is made.
func (s *Service) ResetGrace(ctx context.Context, by string) (GracePeriod, error) {
	if !s.settings {
		return GracePeriod{}, ErrNoSettings
	}
	was, err := s.GraceSetting(ctx)
	if err != nil {
		return GracePeriod{}, err
	}
	if was.Source == SourceSetting {
		if err := s.note(ctx, "uploads.grace_reset", by, "from "+period(was)); err != nil {
			return GracePeriod{}, err
		}
		if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM upload_settings WHERE name = ?`), settingGrace); err != nil {
			return GracePeriod{}, fmt.Errorf("uploads: %w", err)
		}
	}
	return s.GraceSetting(ctx)
}
