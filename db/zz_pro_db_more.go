package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type VulnClassStat struct {
	VulnClass string  `json:"vuln_class"`
	Total     int     `json:"total"`
	Confirmed int     `json:"confirmed"`
	Rate      float64 `json:"rate"` // Confirmed / Total
}

func (d *DB) VulnClassStats() (map[string]*VulnClassStat, error) {
	rows, err := d.Query(`SELECT
		COALESCE(vulnclass, ''),
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'confirmed'),
		COUNT(*) FILTER (WHERE status = 'false_positive')
		FROM findings
		GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*VulnClassStat{}
	for rows.Next() {
		var vc string
		var total, confirmed, fp int
		if err := rows.Scan(&vc, &total, &confirmed, &fp); err != nil {
			return nil, err
		}
		if vc == "" {
			continue
		}
		// 分母用「已下结论的」：剔除 pending 与已否定，避免把未验证的当成失败
		decided := confirmed + fp
		st := &VulnClassStat{VulnClass: vc, Total: decided, Confirmed: confirmed}
		if decided > 0 {
			st.Rate = float64(confirmed) / float64(decided)
		}
		out[vc] = st
	}
	return out, rows.Err()
}

func (d *DB) AgentsBoundToTool(toolKey string) ([]string, error) {
	rows, err := d.Query(`SELECT jsonb_array_elements_text(agents) FROM tools WHERE key=$1`, toolKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err == nil {
			out = append(out, k)
		}
	}
	return out, rows.Err()
}

func (s *AssetStore) QueryLiveByType(typ string, limit, offset int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.Query(`
SELECT id, type, company_id, array_to_json(task_ids)::text,
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(c_segment::text,''), port,
       COALESCE(icp,''), array_to_json(bound_domains)::text, array_to_json(open_ports)::text, COALESCE(record_type,''),
       array_to_json(record_value)::text, COALESCE(bundle_id,''), COALESCE(app_name,''),
       COALESCE(category,''), COALESCE(app_description,''), COALESCE(app_icp,''),
       COALESCE(url,''), COALESCE(service_type,''), COALESCE(service_name,''),
       COALESCE(favicon_mmh3,''), status_code, content_length,
       COALESCE(page_title,''), array_to_json(technologies)::text, array_to_json(auth)::text,
       COALESCE(method,''), array_to_json(params)::text, extra, last_seen::text,
       honeypot_score, COALESCE(honeypot_evidence,'')
FROM assets a
WHERE type = $1
  AND NOT (
    COALESCE(array_length(a.task_ids, 1), 0) > 0
    AND NOT EXISTS (
      SELECT 1 FROM tasks t
      WHERE t.id = ANY(a.task_ids) AND t.deleted_at IS NULL
    )
  )
ORDER BY last_seen DESC, id DESC
LIMIT $2 OFFSET $3`, typ, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssets(rows)
}

func (d *DB) CreateWebShellConversationInTask(agentKey, title string, sessionID, taskID int64) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`INSERT INTO conversations(agent_key, title, task_id, webshell_session_id) VALUES ($1,$2,NULLIF($3,0),NULLIF($4,0)) RETURNING `+convCols, agentKey, title, taskID, sessionID))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) FindWebShellTaskConversation(agentKey string, sessionID, taskID int64) (*Conversation, error) {
	if sessionID <= 0 || taskID <= 0 {
		return nil, nil
	}
	c, err := scanConv(d.QueryRow(`SELECT `+convCols+` FROM conversations WHERE agent_key=$1 AND webshell_session_id=$2 AND task_id=$3 ORDER BY id DESC LIMIT 1`, agentKey, sessionID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) CreateC2Conversation(agentKey, title string, sessionID int64) (*Conversation, error) {
	c, err := scanConv(d.QueryRow(`INSERT INTO conversations(agent_key, title, c2_session_id) VALUES ($1,$2,NULLIF($3,0)) RETURNING `+convCols, agentKey, title, sessionID))
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func Probe(dsn string) (int, error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return -1, err
	}
	defer sqlDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return -1, err
	}
	var n int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM llm_profiles`).Scan(&n); err != nil {
		return -1, nil
	}
	return n, nil
}
