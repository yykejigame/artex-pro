package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	siteProbeTimeout   = 14 * time.Second
	siteProbeMaxBody   = 48 << 10
	siteProbeMaxRedir  = 6
	siteProbeMaxURLs   = 200
	siteProbeMaxConc   = 30
	siteProbeMinConc   = 1
	siteProbeDefaultCo = 12
)

var (
	reHTMLTitle     = regexp.MustCompile(`(?is)<title[^>]*>([^<]{0,200})</title>`)
	reMetaGenerator = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`)
	reScriptHint    = regexp.MustCompile(`(?is)(?:/assets/|/_nuxt/|wp-content|discuz|thinkphp|laravel|django|spring-boot)`)
)

type siteProbeInput struct {
	Sites []struct {
		URL  string `json:"url"`
		Name string `json:"name,omitempty"`
	} `json:"sites"`
	URLs           []string `json:"urls"`
	OnlyReachable  *bool    `json:"only_reachable"`
	Concurrency    int      `json:"concurrency"`
	PersistAssets  bool     `json:"persist_assets"`
	RelatedToTask  *bool    `json:"related_to_task"`
}

type siteProbeResult struct {
	URL           string         `json:"url"`
	Name          string         `json:"name,omitempty"`
	Reachable     bool           `json:"reachable"`
	Status        int            `json:"status,omitempty"`
	FinalURL      string         `json:"final_url,omitempty"`
	Title         string         `json:"title,omitempty"`
	Server        string         `json:"server,omitempty"`
	PoweredBy     string         `json:"x_powered_by,omitempty"`
	Technologies  []string       `json:"technologies,omitempty"`
	Error         string         `json:"error,omitempty"`
	AssetID       int64          `json:"asset_id,omitempty"`
	ResponseMs    int64          `json:"response_ms,omitempty"`
}

func (t *ToolSet) batchProbeSites() actool.CoreTool {
	desc := "批量探测网址是否可访问，并对可达站点做轻量技术指纹（Server、标题、常见 CMS/框架线索）。用于行业门户搜集后的筛选与建档：只保留 reachable 结果时可设 only_reachable=true。支持 persist_assets 把可达站点写入资产图（type=app，url=最终地址）。单次最多 " + fmt.Sprint(siteProbeMaxURLs) + " 个 URL。"
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"sites": map[string]any{
				"type": "array",
				"description": "带可选名称的站点列表",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"url":  map[string]any{"type": "string", "description": "http(s):// 或域名"},
						"name": map[string]any{"type": "string", "description": "机构/学校/医院名称"},
					},
					"required": []any{"url"},
				},
			},
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "仅 URL 列表（与 sites 二选一或合并）",
			},
			"only_reachable": map[string]any{"type": "boolean", "description": "只返回可达站点，默认 true"},
			"concurrency":    map[string]any{"type": "integer", "description": fmt.Sprintf("并发数 1-%d，默认 %d", siteProbeMaxConc, siteProbeDefaultCo)},
			"persist_assets": map[string]any{"type": "boolean", "description": "为 true 时将可达站点写入资产图（HTTP service）"},
			"related_to_task": map[string]any{"type": "boolean", "description": "persist 时是否 related=true 入任务范围，默认 true"},
		},
	}
	return actool.Build(actool.Spec{
		Name: "batch_probe_sites", Description: desc, Schema: schema,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var raw siteProbeInput
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf(fmt.Sprintf("参数 JSON 无效: %v", err)), nil
			}
			entries := collectProbeURLs(raw)
			if len(entries) == 0 {
				return actool.Errorf("请提供 sites 或 urls"), nil
			}
			if len(entries) > siteProbeMaxURLs {
				return actool.Errorf(fmt.Sprintf("超过单次上限 %d，请分批", siteProbeMaxURLs)), nil
			}
			onlyReach := true
			if raw.OnlyReachable != nil {
				onlyReach = *raw.OnlyReachable
			}
			conc := raw.Concurrency
			if conc <= 0 {
				conc = siteProbeDefaultCo
			}
			if conc > siteProbeMaxConc {
				conc = siteProbeMaxConc
			}
			if conc < siteProbeMinConc {
				conc = siteProbeMinConc
			}
			related := true
			if raw.RelatedToTask != nil {
				related = *raw.RelatedToTask
			}

			results := runSiteProbes(ctx, entries, conc)
			if raw.PersistAssets && t.as != nil {
				for i := range results {
					if !results[i].Reachable {
						continue
					}
					u := results[i].FinalURL
					if u == "" {
						u = results[i].URL
					}
					sc := results[i].Status
					req := db.UpsertHTTPServiceReq{
						URL:          u,
						Technologies: results[i].Technologies,
						StatusCode:   &sc,
						PageTitle:    results[i].Title,
						TaskID:       t.taskID,
					}
					id, err := t.as.UpsertHTTPService(req)
					if err == nil && id > 0 {
						results[i].AssetID = id
						if related && t.taskID > 0 {
							_ = t.as.AddAutoScope(t.taskID, "service", "", u, "")
						}
						if t.enrich != nil {
							t.enrich.ProbeSite(ctx, id, u)
						}
					}
				}
			}

			out := make([]siteProbeResult, 0, len(results))
			for _, r := range results {
				if onlyReach && !r.Reachable {
					continue
				}
				out = append(out, r)
			}
			summary := map[string]any{
				"total":      len(entries),
				"reachable":  countReachable(results),
				"returned":   len(out),
				"only_reachable": onlyReach,
				"results":    out,
			}
			b, _ := json.MarshalIndent(summary, "", "  ")
			return actool.Text(string(b)), nil
		},
	})
}

type probeEntry struct {
	url, name string
}

func collectProbeURLs(in siteProbeInput) []probeEntry {
	seen := map[string]bool{}
	var out []probeEntry
	add := func(u, name string) {
		u = normalizeProbeURL(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, probeEntry{url: u, name: strings.TrimSpace(name)})
	}
	for _, s := range in.Sites {
		add(s.URL, s.Name)
	}
	for _, u := range in.URLs {
		add(u, "")
	}
	return out
}

func normalizeProbeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func countReachable(rs []siteProbeResult) int {
	n := 0
	for _, r := range rs {
		if r.Reachable {
			n++
		}
	}
	return n
}

func runSiteProbes(ctx context.Context, entries []probeEntry, conc int) []siteProbeResult {
	client := &http.Client{
		Timeout: siteProbeTimeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 8 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= siteProbeMaxRedir {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	out := make([]siteProbeResult, len(entries))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, e := range entries {
		wg.Add(1)
		go func(i int, e probeEntry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				out[i] = siteProbeResult{URL: e.url, Name: e.name, Error: ctx.Err().Error()}
				return
			}
			out[i] = probeOne(ctx, client, e)
		}(i, e)
	}
	wg.Wait()
	return out
}

func probeOne(ctx context.Context, client *http.Client, e probeEntry) siteProbeResult {
	res := siteProbeResult{URL: e.url, Name: e.name}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.url, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")

	resp, err := client.Do(req)
	res.ResponseMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.Status = resp.StatusCode
	res.FinalURL = resp.Request.URL.String()
	res.Server = resp.Header.Get("Server")
	res.PoweredBy = resp.Header.Get("X-Powered-By")

	body, _ := io.ReadAll(io.LimitReader(resp.Body, siteProbeMaxBody))
	title, gen := parseHTMLHints(string(body))
	res.Title = title
	res.Technologies = fingerprintTech(resp, string(body), gen)

	res.Reachable = resp.StatusCode >= 200 && resp.StatusCode < 400
	if !res.Reachable && resp.StatusCode >= 400 && resp.StatusCode < 500 && strings.TrimSpace(title) != "" {
		// 4xx 但站点有响应体（软封禁），标记 reachable 供人工复核
		res.Reachable = true
		res.Technologies = append(res.Technologies, "http_"+fmt.Sprint(resp.StatusCode))
	}
	return res
}

func parseHTMLHints(html string) (title, generator string) {
	if m := reHTMLTitle.FindStringSubmatch(html); len(m) > 1 {
		title = strings.TrimSpace(htmlUnescape(m[1]))
	}
	if m := reMetaGenerator.FindStringSubmatch(html); len(m) > 1 {
		generator = strings.TrimSpace(htmlUnescape(m[1]))
	}
	return title, generator
}

func htmlUnescape(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.Join(strings.Fields(s), " ")
}

func fingerprintTech(resp *http.Response, body, generator string) []string {
	var tech []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, existing := range tech {
			if strings.EqualFold(existing, s) {
				return
			}
		}
		tech = append(tech, s)
	}
	if generator != "" {
		add(generator)
	}
	lower := strings.ToLower(body)
	hdr := strings.ToLower(resp.Header.Get("Server") + " " + resp.Header.Get("X-Powered-By"))
	combined := lower + " " + hdr

	rules := []struct {
		substr, label string
	}{
		{"wp-content", "WordPress"},
		{"/drupal", "Drupal"},
		{"joomla", "Joomla"},
		{"discuz", "Discuz!"},
		{"thinkphp", "ThinkPHP"},
		{"laravel", "Laravel"},
		{"django", "Django"},
		{"spring", "Spring"},
		{"vue", "Vue.js"},
		{"react", "React"},
		{"next.js", "Next.js"},
		{"nuxt", "Nuxt"},
		{"nginx", "nginx"},
		{"apache", "Apache"},
		{"iis", "Microsoft-IIS"},
		{"openresty", "OpenResty"},
		{"tengine", "Tengine"},
		{"宝塔", "Baota/面板"},
		{"dedecms", "DedeCMS"},
		{"empirecms", "EmpireCMS"},
	}
	for _, r := range rules {
		if strings.Contains(combined, r.substr) {
			add(r.label)
		}
	}
	if reScriptHint.MatchString(lower) && len(tech) == 0 {
		add("SPA/静态资源栈(待深入)")
	}
	if len(tech) == 0 && resLooksHTML(resp) {
		add("HTML(栈未识别)")
	}
	return tech
}

func resLooksHTML(resp *http.Response) bool {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "html") || strings.Contains(ct, "text/")
}