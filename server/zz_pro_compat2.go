package server

import (
	"context"
	"os"
	"time"

	"fmt"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/golang-jwt/jwt/v5"
	"strings"
)

// --- Pro 0.4.12 compat bits ---

const settingRoEEnforcement = "roe_enforcement"
const payoutAnalystAgentKey = "payout_analyst"

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func invalidateSkillListCache() {}

func (s *logSinkT) ClearRing() {
	s.mu.Lock()
	s.ring = nil
	s.mu.Unlock()
}

func scopeRulesFromRows(rows []db.TaskScope) []guard.ScopeRule {
	out := make([]guard.ScopeRule, 0, len(rows))
	for _, r := range rows {
		switch r.Kind {
		case "root_domain", "subdomain":
			if r.Domain != "" {
				out = append(out, guard.ScopeRule{Kind: "domain", Value: r.Domain})
			}
		case "ip", "cidr":
			if r.Net != "" {
				out = append(out, guard.ScopeRule{Kind: "cidr", Value: r.Net})
			}
		case "icp":
			if r.Value != "" {
				out = append(out, guard.ScopeRule{Kind: "icp", Value: r.Value})
			}
		case "keyword":
			if r.Value != "" {
				out = append(out, guard.ScopeRule{Kind: "keyword", Value: r.Value})
			}
		}
	}
	return out
}

type authClaims struct {
	Ver  int64  `json:"ver"`
	Role string `json:"role,omitempty"`
	jwt.RegisteredClaims
}

func parseAccessToken(tokenStr string, key []byte) (*authClaims, error) {
	claims := &authClaims{}
	if _, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}); err != nil {
		return nil, err
	}
	return claims, nil
}

func isLLMAuthError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "status 401") || strings.Contains(s, "status 403")
}

func isLLMQuotaError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "status 402") || strings.Contains(s, "status 429")
}

// keep imports used
var _ = context.Background
var _ = time.Second

func (s *Server) SetListenAddr(addr string) { s.listenAddr = addr }
func (s *Server) SetGate(g *Gate)           { s.gate = g }
