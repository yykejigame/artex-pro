package db

func (s *AssetStore) TaskScopeExpanded(taskID int64) ([]TaskScope, error) {
	if taskID <= 0 {
		return nil, nil
	}
	// company_id 必须选出来：下面靠 ts.CompanyID != nil 判断这一行是不是
	// 「关联企业」那种要展开的 scope。漏了它 CompanyID 恒为 nil，展开分支
	// 永远不执行 —— 表现就是关联公司的资产在 graph_overview 里能看到，
	// add_intent 却被「不在本任务范围内」拦掉。
	rows, err := s.db.Query(`
SELECT id, task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(source,''), company_id
FROM task_scope WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]TaskScope, 0, 16)
	companyIDs := make([]int64, 0, 4)
	for rows.Next() {
		var ts TaskScope
		if err := rows.Scan(&ts.ID, &ts.TaskID, &ts.Kind, &ts.Domain, &ts.Net, &ts.Value, &ts.Source, &ts.CompanyID); err != nil {
			return nil, err
		}
		if ts.Kind == "company" && ts.CompanyID != nil {
			companyIDs = append(companyIDs, *ts.CompanyID)
			continue
		}
		out = append(out, ts)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(companyIDs) == 0 {
		return out, nil
	}

	// 展开 company_scope
	crows, err := s.db.Query(`
SELECT id, company_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'')
FROM company_scope WHERE company_id = ANY($1)`, companyIDs)
	if err != nil {
		return out, nil // 展开失败不影响主流程，返回已读到的部分
	}
	defer crows.Close()
	for crows.Next() {
		var (
			id     int64
			cid    int64
			kind   string
			domain string
			netStr string
			value  string
		)
		if err := crows.Scan(&id, &cid, &kind, &domain, &netStr, &value); err != nil {
			continue
		}
		switch kind {
		// company_scope 里域名类条目存的是 kind="domain"（企业台账 AddScopeInputs
		// 用的就是这个名字），展开时必须一并认 —— 只认 root_domain/subdomain
		// 的话，公司名下最关键的域名范围整块漏掉，展开结果只剩 ip/cidr/icp。
		case "domain", "root_domain", "subdomain":
			if domain != "" {
				out = append(out, TaskScope{Kind: "root_domain", Domain: domain, Source: "company"})
			}
		case "ip", "cidr":
			if netStr != "" {
				out = append(out, TaskScope{Kind: "cidr", Net: netStr, Source: "company"})
			}
		case "icp":
			if value != "" {
				out = append(out, TaskScope{Kind: "icp", Value: value, Source: "company"})
			}
		}
	}
	return out, nil
}
