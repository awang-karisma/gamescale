package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"gamescale/control/crypto"
	_ "modernc.org/sqlite"
)

//go:embed migrations/001_init.sql
var initMigration string

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	connStr := dbPath
	if !strings.Contains(connStr, "?") {
		connStr += "?_pragma=busy_timeout(5000)&_pragma=journal_mode(wal)&_pragma=foreign_keys(1)"
	} else if !strings.Contains(connStr, "_pragma=") {
		connStr += "&_pragma=busy_timeout(5000)&_pragma=journal_mode(wal)&_pragma=foreign_keys(1)"
	}

	db, err := sql.Open("sqlite", connStr)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) migrate() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(initMigration); err != nil {
		return fmt.Errorf("exec 001_init.sql: %w", err)
	}
	return tx.Commit()
}

func (s *Store) UpsertUser(googleSub, email, displayName string, bootstrapEmails []string) (User, error) {
	now := time.Now()
	nowUnix := now.Unix()

	isBootstrap := false
	for _, b := range bootstrapEmails {
		if strings.EqualFold(strings.TrimSpace(b), strings.TrimSpace(email)) && strings.TrimSpace(email) != "" {
			isBootstrap = true
			break
		}
	}

	var u User
	var createdAtUnix, updatedAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, google_sub, email, display_name, role, status, created_at, updated_at FROM users WHERE google_sub = ?`,
		googleSub,
	)
	err := row.Scan(&u.ID, &u.GoogleSub, &u.Email, &u.DisplayName, &u.Role, &u.Status, &createdAtUnix, &updatedAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		u = User{
			ID:          NewID(),
			GoogleSub:   googleSub,
			Email:       email,
			DisplayName: displayName,
			Role:        "player",
			Status:      "pending",
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if isBootstrap {
			u.Role = "admin"
			u.Status = "active"
		}
		_, err := s.db.Exec(
			`INSERT INTO users (id, google_sub, email, display_name, role, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			u.ID, u.GoogleSub, u.Email, u.DisplayName, u.Role, u.Status, nowUnix, nowUnix,
		)
		if err != nil {
			return User{}, fmt.Errorf("insert user: %w", err)
		}
		return u, nil
	} else if err != nil {
		return User{}, fmt.Errorf("query user: %w", err)
	}

	u.Email = email
	u.DisplayName = displayName
	u.UpdatedAt = now
	if isBootstrap && u.Role != "admin" {
		u.Role = "admin"
		u.Status = "active"
	}

	_, err = s.db.Exec(
		`UPDATE users SET email = ?, display_name = ?, role = ?, status = ?, updated_at = ? WHERE id = ?`,
		u.Email, u.DisplayName, u.Role, u.Status, nowUnix, u.ID,
	)
	if err != nil {
		return User{}, fmt.Errorf("update user: %w", err)
	}
	u.CreatedAt = time.Unix(createdAtUnix, 0)
	return u, nil
}

func (s *Store) GetUserByID(id string) (*User, error) {
	var u User
	var createdAtUnix, updatedAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, google_sub, email, display_name, role, status, created_at, updated_at FROM users WHERE id = ?`,
		id,
	)
	err := row.Scan(&u.ID, &u.GoogleSub, &u.Email, &u.DisplayName, &u.Role, &u.Status, &createdAtUnix, &updatedAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	u.CreatedAt = time.Unix(createdAtUnix, 0)
	u.UpdatedAt = time.Unix(updatedAtUnix, 0)
	return &u, nil
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT id, google_sub, email, display_name, role, status, created_at, updated_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		var createdAtUnix, updatedAtUnix int64
		if err := rows.Scan(&u.ID, &u.GoogleSub, &u.Email, &u.DisplayName, &u.Role, &u.Status, &createdAtUnix, &updatedAtUnix); err != nil {
			return nil, err
		}
		u.CreatedAt = time.Unix(createdAtUnix, 0)
		u.UpdatedAt = time.Unix(updatedAtUnix, 0)
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) BlockUser(userID string) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	nowUnix := time.Now().Unix()
	if _, err := tx.Exec(`UPDATE users SET status = 'blocked', updated_at = ? WHERE id = ?`, nowUnix, userID); err != nil {
		return nil, fmt.Errorf("block user: %w", err)
	}

	rows, err := tx.Query(`SELECT tailscale_device_id FROM client_devices WHERE user_id = ? AND status != 'revoked'`, userID)
	if err != nil {
		return nil, fmt.Errorf("query user devices: %w", err)
	}
	var deviceIDs []string
	for rows.Next() {
		var devID string
		if err := rows.Scan(&devID); err != nil {
			rows.Close()
			return nil, err
		}
		if devID != "" {
			deviceIDs = append(deviceIDs, devID)
		}
	}
	rows.Close()

	if _, err := tx.Exec(`UPDATE client_devices SET status = 'revoked' WHERE user_id = ? AND status != 'revoked'`, userID); err != nil {
		return nil, fmt.Errorf("revoke user devices: %w", err)
	}

	return deviceIDs, tx.Commit()
}

func (s *Store) UpsertTailscaleConfig(cfg TailscaleConfig, masterKey [32]byte) (tailnetChanged bool, err error) {
	clientSecretEnc, err := crypto.Seal(masterKey, []byte(cfg.ClientOAuthSecret), []byte("client_oauth_secret"))
	if err != nil {
		return false, fmt.Errorf("seal client secret: %w", err)
	}
	adminSecretEnc, err := crypto.Seal(masterKey, []byte(cfg.AdminOAuthSecret), []byte("admin_oauth_secret"))
	if err != nil {
		return false, fmt.Errorf("seal admin secret: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingTailnet string
	err = tx.QueryRow(`SELECT tailnet FROM tailscale_config WHERE id = 1`).Scan(&existingTailnet)
	if err == nil {
		if existingTailnet != cfg.Tailnet {
			tailnetChanged = true
			if _, err := tx.Exec(`UPDATE client_devices SET status = 'revoked' WHERE status != 'revoked'`); err != nil {
				return false, fmt.Errorf("cascade revoke devices: %w", err)
			}
			if _, err := tx.Exec(`UPDATE enrollments SET status = 'expired' WHERE status IN ('key_issued', 'claimed')`); err != nil {
				return false, fmt.Errorf("cascade expire enrollments: %w", err)
			}
			if _, err := tx.Exec(`UPDATE game_servers SET status = 'disabled', tailscale_device_id = '', stable_id = ''`); err != nil {
				return false, fmt.Errorf("cascade disable servers: %w", err)
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("check existing tailscale config: %w", err)
	}

	nowUnix := time.Now().Unix()
	_, err = tx.Exec(
		`INSERT INTO tailscale_config (id, tailnet, client_oauth_id, client_oauth_secret_enc, admin_oauth_id, admin_oauth_secret_enc, updated_by, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			tailnet = excluded.tailnet,
			client_oauth_id = excluded.client_oauth_id,
			client_oauth_secret_enc = excluded.client_oauth_secret_enc,
			admin_oauth_id = excluded.admin_oauth_id,
			admin_oauth_secret_enc = excluded.admin_oauth_secret_enc,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		cfg.Tailnet, cfg.ClientOAuthID, clientSecretEnc, cfg.AdminOAuthID, adminSecretEnc, cfg.UpdatedBy, nowUnix,
	)
	if err != nil {
		return false, fmt.Errorf("upsert tailscale config: %w", err)
	}

	return tailnetChanged, tx.Commit()
}

func (s *Store) GetTailscaleConfig(masterKey [32]byte) (*TailscaleConfig, error) {
	var cfg TailscaleConfig
	var updatedAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, tailnet, client_oauth_id, client_oauth_secret_enc, admin_oauth_id, admin_oauth_secret_enc, updated_by, updated_at FROM tailscale_config WHERE id = 1`,
	)
	err := row.Scan(&cfg.ID, &cfg.Tailnet, &cfg.ClientOAuthID, &cfg.ClientOAuthSecretEnc, &cfg.AdminOAuthID, &cfg.AdminOAuthSecretEnc, &cfg.UpdatedBy, &updatedAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("query tailscale config: %w", err)
	}
	cfg.UpdatedAt = time.Unix(updatedAtUnix, 0)

	cliSecret, err := crypto.Open(masterKey, cfg.ClientOAuthSecretEnc, []byte("client_oauth_secret"))
	if err != nil {
		return nil, fmt.Errorf("open client secret: %w", err)
	}
	adminSecret, err := crypto.Open(masterKey, cfg.AdminOAuthSecretEnc, []byte("admin_oauth_secret"))
	if err != nil {
		return nil, fmt.Errorf("open admin secret: %w", err)
	}
	cfg.ClientOAuthSecret = string(cliSecret)
	cfg.AdminOAuthSecret = string(adminSecret)
	return &cfg, nil
}

func (s *Store) DeleteTailscaleConfig() error {
	_, err := s.db.Exec(`DELETE FROM tailscale_config WHERE id = 1`)
	return err
}

func (s *Store) CreateEnrollment(e Enrollment) error {
	_, err := s.db.Exec(
		`INSERT INTO enrollments (id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.UserID, e.ExpectedHostname, e.TailscaleKeyID, e.TailscaleDeviceID, e.NodeKey, e.StableID, e.Status, e.ExpiresAt.Unix(), e.CreatedAt.Unix(),
	)
	return err
}

func (s *Store) GetEnrollment(id string) (*Enrollment, error) {
	var e Enrollment
	var expiresAtUnix, createdAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at FROM enrollments WHERE id = ?`,
		id,
	)
	err := row.Scan(&e.ID, &e.UserID, &e.ExpectedHostname, &e.TailscaleKeyID, &e.TailscaleDeviceID, &e.NodeKey, &e.StableID, &e.Status, &expiresAtUnix, &createdAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	e.ExpiresAt = time.Unix(expiresAtUnix, 0)
	e.CreatedAt = time.Unix(createdAtUnix, 0)
	return &e, nil
}

func (s *Store) ClaimEnrollment(id, nodeKey, stableID, tailscaleDeviceID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var e Enrollment
	var expiresAtUnix, createdAtUnix int64
	row := tx.QueryRow(
		`SELECT id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at FROM enrollments WHERE id = ?`,
		id,
	)
	err = row.Scan(&e.ID, &e.UserID, &e.ExpectedHostname, &e.TailscaleKeyID, &e.TailscaleDeviceID, &e.NodeKey, &e.StableID, &e.Status, &expiresAtUnix, &createdAtUnix)
	if err != nil {
		return fmt.Errorf("load enrollment: %w", err)
	}

	_, err = tx.Exec(
		`UPDATE enrollments SET status = 'claimed', node_key = ?, stable_id = ?, tailscale_device_id = ? WHERE id = ?`,
		nodeKey, stableID, tailscaleDeviceID, id,
	)
	if err != nil {
		return fmt.Errorf("update enrollment to claimed: %w", err)
	}

	nowUnix := time.Now().Unix()
	deviceID := NewID()
	// Insert or replace pending client_device
	_, err = tx.Exec(
		`INSERT INTO client_devices (id, user_id, name, tailscale_device_id, stable_id, node_key, node_id, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, 'pending', ?)
		ON CONFLICT(tailscale_device_id) DO UPDATE SET
			stable_id = excluded.stable_id,
			node_key = excluded.node_key,
			status = 'pending'`,
		deviceID, e.UserID, e.ExpectedHostname, tailscaleDeviceID, stableID, nodeKey, nowUnix,
	)
	if err != nil {
		return fmt.Errorf("insert client_devices pending: %w", err)
	}

	return tx.Commit()
}

func (s *Store) ApproveEnrollment(id, approvedBy string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var e Enrollment
	var expiresAtUnix, createdAtUnix int64
	row := tx.QueryRow(
		`SELECT id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at FROM enrollments WHERE id = ?`,
		id,
	)
	if err := row.Scan(&e.ID, &e.UserID, &e.ExpectedHostname, &e.TailscaleKeyID, &e.TailscaleDeviceID, &e.NodeKey, &e.StableID, &e.Status, &expiresAtUnix, &createdAtUnix); err != nil {
		return fmt.Errorf("load enrollment: %w", err)
	}

	nowUnix := time.Now().Unix()
	if _, err := tx.Exec(`UPDATE enrollments SET status = 'approved' WHERE id = ?`, id); err != nil {
		return fmt.Errorf("update enrollment status: %w", err)
	}

	_, err = tx.Exec(
		`UPDATE client_devices SET status = 'approved', approved_by = ?, approved_at = ? WHERE tailscale_device_id = ? OR (stable_id = ? AND stable_id != '')`,
		approvedBy, nowUnix, e.TailscaleDeviceID, e.StableID,
	)
	if err != nil {
		return fmt.Errorf("update client device approved: %w", err)
	}

	if _, err := tx.Exec(`UPDATE users SET status = 'active' WHERE id = ? AND status = 'pending'`, e.UserID); err != nil {
		return fmt.Errorf("activate user: %w", err)
	}

	return tx.Commit()
}

func (s *Store) RejectEnrollment(id string) (deletedTailscaleDeviceID string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var e Enrollment
	var expiresAtUnix, createdAtUnix int64
	row := tx.QueryRow(
		`SELECT id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at FROM enrollments WHERE id = ?`,
		id,
	)
	if err := row.Scan(&e.ID, &e.UserID, &e.ExpectedHostname, &e.TailscaleKeyID, &e.TailscaleDeviceID, &e.NodeKey, &e.StableID, &e.Status, &expiresAtUnix, &createdAtUnix); err != nil {
		return "", fmt.Errorf("load enrollment: %w", err)
	}

	if _, err := tx.Exec(`UPDATE enrollments SET status = 'rejected' WHERE id = ?`, id); err != nil {
		return "", fmt.Errorf("update enrollment rejected: %w", err)
	}

	if e.TailscaleDeviceID != "" {
		_, _ = tx.Exec(`DELETE FROM client_devices WHERE tailscale_device_id = ?`, e.TailscaleDeviceID)
	}

	return e.TailscaleDeviceID, tx.Commit()
}

func (s *Store) RevokeDevice(deviceID string) (string, error) {
	var tsDevID string
	err := s.db.QueryRow(`SELECT tailscale_device_id FROM client_devices WHERE id = ?`, deviceID).Scan(&tsDevID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	_, err = s.db.Exec(`UPDATE client_devices SET status = 'revoked' WHERE id = ?`, deviceID)
	if err != nil {
		return "", fmt.Errorf("update device revoked: %w", err)
	}
	return tsDevID, nil
}

func (s *Store) CreateGameServer(gs GameServer) error {
	_, err := s.db.Exec(
		`INSERT INTO game_servers (id, name, hostname, tailscale_device_id, stable_id, region, forwards_json, service_token_hash, status, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		gs.ID, gs.Name, gs.Hostname, gs.TailscaleDeviceID, gs.StableID, gs.Region, gs.ForwardsJSON, gs.ServiceTokenHash, gs.Status, gs.CreatedBy, gs.CreatedAt.Unix(),
	)
	return err
}

func (s *Store) GetGameServerByID(id string) (*GameServer, error) {
	var gs GameServer
	var createdAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, name, hostname, tailscale_device_id, stable_id, region, forwards_json, service_token_hash, status, created_by, created_at FROM game_servers WHERE id = ?`,
		id,
	)
	err := row.Scan(&gs.ID, &gs.Name, &gs.Hostname, &gs.TailscaleDeviceID, &gs.StableID, &gs.Region, &gs.ForwardsJSON, &gs.ServiceTokenHash, &gs.Status, &gs.CreatedBy, &createdAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	gs.CreatedAt = time.Unix(createdAtUnix, 0)
	return &gs, nil
}

func (s *Store) RegisterGameServer(id, tailscaleDeviceID, stableID string) error {
	_, err := s.db.Exec(
		`UPDATE game_servers SET status = 'active', tailscale_device_id = ?, stable_id = ? WHERE id = ?`,
		tailscaleDeviceID, stableID, id,
	)
	return err
}

func (s *Store) DisableGameServer(id string) error {
	_, err := s.db.Exec(`UPDATE game_servers SET status = 'disabled' WHERE id = ?`, id)
	return err
}

func (s *Store) GetDeviceByStableID(stableID string) (*ClientDevice, *User, error) {
	var cd ClientDevice
	var u User
	var devApprovedAt, devLastSeenAt *int64
	var devCreatedAtUnix, userCreatedAtUnix, userUpdatedAtUnix int64
	var appBy sql.NullString

	query := `
		SELECT
			cd.id, cd.user_id, cd.name, cd.tailscale_device_id, cd.stable_id, cd.node_key, cd.node_id, cd.status, cd.approved_by, cd.approved_at, cd.last_seen_at, cd.created_at,
			u.id, u.google_sub, u.email, u.display_name, u.role, u.status, u.created_at, u.updated_at
		FROM client_devices cd
		JOIN users u ON cd.user_id = u.id
		WHERE cd.stable_id = ?
	`
	row := s.db.QueryRow(query, stableID)
	err := row.Scan(
		&cd.ID, &cd.UserID, &cd.Name, &cd.TailscaleDeviceID, &cd.StableID, &cd.NodeKey, &cd.NodeID, &cd.Status, &appBy, &devApprovedAt, &devLastSeenAt, &devCreatedAtUnix,
		&u.ID, &u.GoogleSub, &u.Email, &u.DisplayName, &u.Role, &u.Status, &userCreatedAtUnix, &userUpdatedAtUnix,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("query device by stable_id: %w", err)
	}

	cd.CreatedAt = time.Unix(devCreatedAtUnix, 0)
	if appBy.Valid {
		cd.ApprovedBy = &appBy.String
	}
	if devApprovedAt != nil {
		t := time.Unix(*devApprovedAt, 0)
		cd.ApprovedAt = &t
	}
	if devLastSeenAt != nil {
		t := time.Unix(*devLastSeenAt, 0)
		cd.LastSeenAt = &t
	}

	u.CreatedAt = time.Unix(userCreatedAtUnix, 0)
	u.UpdatedAt = time.Unix(userUpdatedAtUnix, 0)
	return &cd, &u, nil
}

func (s *Store) GetGameServerByTokenHash(tokenHash string) (*GameServer, error) {
	var gs GameServer
	var createdAtUnix int64
	row := s.db.QueryRow(
		`SELECT id, name, hostname, tailscale_device_id, stable_id, region, forwards_json, service_token_hash, status, created_by, created_at FROM game_servers WHERE service_token_hash = ?`,
		tokenHash,
	)
	err := row.Scan(&gs.ID, &gs.Name, &gs.Hostname, &gs.TailscaleDeviceID, &gs.StableID, &gs.Region, &gs.ForwardsJSON, &gs.ServiceTokenHash, &gs.Status, &gs.CreatedBy, &createdAtUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	gs.CreatedAt = time.Unix(createdAtUnix, 0)
	return &gs, nil
}

func (s *Store) ListPendingEnrollments() ([]Enrollment, error) {
	rows, err := s.db.Query(
		`SELECT id, user_id, expected_hostname, tailscale_key_id, tailscale_device_id, node_key, stable_id, status, expires_at, created_at FROM enrollments WHERE status = 'claimed' ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Enrollment
	for rows.Next() {
		var e Enrollment
		var expiresAtUnix, createdAtUnix int64
		if err := rows.Scan(&e.ID, &e.UserID, &e.ExpectedHostname, &e.TailscaleKeyID, &e.TailscaleDeviceID, &e.NodeKey, &e.StableID, &e.Status, &expiresAtUnix, &createdAtUnix); err != nil {
			return nil, err
		}
		e.ExpiresAt = time.Unix(expiresAtUnix, 0)
		e.CreatedAt = time.Unix(createdAtUnix, 0)
		list = append(list, e)
	}
	return list, rows.Err()
}

func (s *Store) ListActiveServers() ([]GameServer, error) {
	rows, err := s.db.Query(
		`SELECT id, name, hostname, tailscale_device_id, stable_id, region, forwards_json, service_token_hash, status, created_by, created_at FROM game_servers WHERE status = 'active' ORDER BY name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []GameServer
	for rows.Next() {
		var gs GameServer
		var createdAtUnix int64
		if err := rows.Scan(&gs.ID, &gs.Name, &gs.Hostname, &gs.TailscaleDeviceID, &gs.StableID, &gs.Region, &gs.ForwardsJSON, &gs.ServiceTokenHash, &gs.Status, &gs.CreatedBy, &createdAtUnix); err != nil {
			return nil, err
		}
		gs.CreatedAt = time.Unix(createdAtUnix, 0)
		list = append(list, gs)
	}
	return list, rows.Err()
}

func (s *Store) ListUserDevices(userID string) ([]ClientDevice, error) {
	rows, err := s.db.Query(
		`SELECT id, user_id, name, tailscale_device_id, stable_id, node_key, node_id, status, approved_by, approved_at, last_seen_at, created_at FROM client_devices WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ClientDevice
	for rows.Next() {
		var cd ClientDevice
		var devApprovedAt, devLastSeenAt *int64
		var devCreatedAtUnix int64
		var appBy sql.NullString
		if err := rows.Scan(&cd.ID, &cd.UserID, &cd.Name, &cd.TailscaleDeviceID, &cd.StableID, &cd.NodeKey, &cd.NodeID, &cd.Status, &appBy, &devApprovedAt, &devLastSeenAt, &devCreatedAtUnix); err != nil {
			return nil, err
		}
		cd.CreatedAt = time.Unix(devCreatedAtUnix, 0)
		if appBy.Valid {
			cd.ApprovedBy = &appBy.String
		}
		if devApprovedAt != nil {
			t := time.Unix(*devApprovedAt, 0)
			cd.ApprovedAt = &t
		}
		if devLastSeenAt != nil {
			t := time.Unix(*devLastSeenAt, 0)
			cd.LastSeenAt = &t
		}
		list = append(list, cd)
	}
	return list, rows.Err()
}

func (s *Store) ExpireStaleEnrollments(keyTTL, claimTTL time.Duration) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now()
	nowUnix := now.Unix()
	keyCutoffUnix := now.Add(-keyTTL).Unix()
	claimCutoffUnix := now.Add(-claimTTL).Unix()

	// Expire key_issued enrollments past expiry or keyCutoff
	_, err = tx.Exec(
		`UPDATE enrollments SET status = 'expired' WHERE status = 'key_issued' AND (expires_at <= ? OR created_at <= ?)`,
		nowUnix, keyCutoffUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("expire key_issued enrollments: %w", err)
	}

	// Find claimed enrollments past claimCutoff
	rows, err := tx.Query(
		`SELECT id, tailscale_device_id FROM enrollments WHERE status = 'claimed' AND created_at <= ?`,
		claimCutoffUnix,
	)
	if err != nil {
		return nil, fmt.Errorf("query stale claimed enrollments: %w", err)
	}

	type staleItem struct {
		id       string
		tsDevID  string
	}
	var stale []staleItem
	for rows.Next() {
		var item staleItem
		if err := rows.Scan(&item.id, &item.tsDevID); err != nil {
			rows.Close()
			return nil, err
		}
		stale = append(stale, item)
	}
	rows.Close()

	var expiredDeviceIDs []string
	for _, item := range stale {
		if _, err := tx.Exec(`UPDATE enrollments SET status = 'expired' WHERE id = ?`, item.id); err != nil {
			return nil, fmt.Errorf("expire enrollment %s: %w", item.id, err)
		}
		if item.tsDevID != "" {
			expiredDeviceIDs = append(expiredDeviceIDs, item.tsDevID)
			_, _ = tx.Exec(`DELETE FROM client_devices WHERE tailscale_device_id = ?`, item.tsDevID)
		}
	}

	return expiredDeviceIDs, tx.Commit()
}

func (s *Store) HasActiveEnrollmentOrDeviceName(name string) (bool, error) {
	var count int
	nowUnix := time.Now().Unix()
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM enrollments WHERE expected_hostname = ? AND status IN ('key_issued', 'claimed') AND expires_at > ?`,
		name, nowUnix,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return true, nil
	}

	err = s.db.QueryRow(
		`SELECT COUNT(*) FROM client_devices WHERE name = ? AND status != 'revoked'`,
		name,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}
