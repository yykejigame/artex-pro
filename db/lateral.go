package db

import (
	"context"
	"time"
)

// Lateral ledgers (local custom): shell and persistence inventories for
// authorized tasks. CRUD + status transitions only; the interesting semantics
// (what counts as alive/removed) are the reporter's.

type Shell struct {
	ID        int64      `json:"id"`
	TaskID    int64      `json:"task_id"`
	Host      string     `json:"host"`
	Username  string     `json:"username"`
	Kind      string     `json:"kind"`
	ConnRef   string     `json:"conn_ref"`
	Secret    string     `json:"secret,omitempty"`
	Status    string     `json:"status"`
	LastCheck *time.Time `json:"last_check,omitempty"`
	Notes     string     `json:"notes"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type Persistence struct {
	ID         int64      `json:"id"`
	TaskID     int64      `json:"task_id"`
	Host       string     `json:"host"`
	Kind       string     `json:"kind"`
	Path       string     `json:"path"`
	PayloadRef string     `json:"payload_ref"`
	Status     string     `json:"status"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	RemovedAt  *time.Time `json:"removed_at,omitempty"`
	Notes      string     `json:"notes"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

func (d *DB) CreateShell(ctx context.Context, s Shell) (Shell, error) {
	var out Shell
	err := d.QueryRowContext(ctx, `INSERT INTO shells(task_id, host, username, kind, conn_ref, secret, status, notes)
VALUES($1,$2,$3,$4,$5,$6,COALESCE(NULLIF($7,''),'unknown'),$8)
RETURNING id, task_id, host, username, kind, conn_ref, secret, status, last_check, notes, created_at, updated_at`,
		s.TaskID, s.Host, s.Username, s.Kind, s.ConnRef, s.Secret, s.Status, s.Notes).
		Scan(&out.ID, &out.TaskID, &out.Host, &out.Username, &out.Kind, &out.ConnRef, &out.Secret, &out.Status, &out.LastCheck, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	return out, err
}

func (d *DB) ListShells(ctx context.Context, limit int) ([]Shell, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, host, username, kind, conn_ref, secret, status, last_check, notes, created_at, updated_at
FROM shells ORDER BY id DESC LIMIT ` + itoa(int64(limit)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Shell{}
	for rows.Next() {
		var s Shell
		if err := rows.Scan(&s.ID, &s.TaskID, &s.Host, &s.Username, &s.Kind, &s.ConnRef, &s.Secret, &s.Status, &s.LastCheck, &s.Notes, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ShellReport updates status/last_check (the reporter probed the connection).
func (d *DB) ShellReport(ctx context.Context, id int64, status string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE shells SET status=COALESCE(NULLIF($2,''),status),
	last_check=CASE WHEN $2<>'' THEN now() ELSE last_check END, updated_at=now() WHERE id=$1`, id, status)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) DeleteShell(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM shells WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) CreatePersistence(ctx context.Context, p Persistence) (Persistence, error) {
	var out Persistence
	err := d.QueryRowContext(ctx, `INSERT INTO persistences(task_id, host, kind, path, payload_ref, status, notes)
VALUES($1,$2,$3,$4,$5,COALESCE(NULLIF($6,''),'active'),$7)
RETURNING id, task_id, host, kind, path, payload_ref, status, last_seen, removed_at, notes, created_at, updated_at`,
		p.TaskID, p.Host, p.Kind, p.Path, p.PayloadRef, p.Status, p.Notes).
		Scan(&out.ID, &out.TaskID, &out.Host, &out.Kind, &out.Path, &out.PayloadRef, &out.Status, &out.LastSeen, &out.RemovedAt, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	return out, err
}

func (d *DB) ListPersistences(ctx context.Context, limit int) ([]Persistence, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, host, kind, path, payload_ref, status, last_seen, removed_at, notes, created_at, updated_at
FROM persistences ORDER BY id DESC LIMIT ` + itoa(int64(limit)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Persistence{}
	for rows.Next() {
		var p Persistence
		if err := rows.Scan(&p.ID, &p.TaskID, &p.Host, &p.Kind, &p.Path, &p.PayloadRef, &p.Status, &p.LastSeen, &p.RemovedAt, &p.Notes, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PersistenceReport updates status; removed also stamps removed_at.
func (d *DB) PersistenceReport(ctx context.Context, id int64, status string) (bool, error) {
	if status == "" {
		status = "unknown"
	}
	res, err := d.ExecContext(ctx, `UPDATE persistences SET status=$2,
	last_seen=CASE WHEN $2<>'removed' THEN now() ELSE last_seen END,
	removed_at=CASE WHEN $2='removed' THEN now() ELSE removed_at END,
	updated_at=now() WHERE id=$1`, id, status)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (d *DB) DeletePersistence(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM persistences WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// LateralCredential is one credential-reuse row for the internal-ops board
// (references only; the secret itself stays in the encrypted store).
type LateralCredential struct {
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"`
	Principal string `json:"principal"`
	Host      string `json:"host"`
}

// LateralCredentials aggregates credential references across tasks: rows that
// appear on more than one host are the reuse candidates the board highlights.
func (d *DB) LateralCredentials(ctx context.Context, limit int) ([]LateralCredential, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `SELECT task_id, COALESCE(domain,''), username, COALESCE(note,'')
FROM task_credentials ORDER BY id DESC LIMIT ` + itoa(int64(limit)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LateralCredential{}
	for rows.Next() {
		var c LateralCredential
		if err := rows.Scan(&c.TaskID, &c.Kind, &c.Principal, &c.Host); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
