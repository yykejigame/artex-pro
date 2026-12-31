package agent

import (
	"errors"
	"strings"
)

// Pro 0.4.12 added these in its vendored norma (third_party/norma/llm/errcode.go);
// our norma v0.4.13 does not carry them, so keep equivalent local helpers.
var errContextOverflowLocal = errors.New("llm context overflow (local budget)")

func isContextOverflow(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errContextOverflowLocal) {
		return true
	}
	return looksLikeContextOverflowText(err.Error())
}

func looksLikeContextOverflowText(s string) bool {
	s = strings.ToLower(s)
	for _, k := range []string{
		"context limit", "context length", "context_length", "maximum context",
		"exceed", "too long", "too many tokens", "input tokens exceed",
		"reduce the length", "prompt is too long", "token limit",
	} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// fact confidence tiers (from Pro 0.4.12 agent/tools.go)
const (
	FactConfidenceObserved  = "observed"
	FactConfidenceInferred  = "inferred"
	FactConfidenceConfirmed = "confirmed"
)

func normalizeFactConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case FactConfidenceInferred:
		return FactConfidenceInferred
	case FactConfidenceConfirmed:
		return FactConfidenceConfirmed
	default:
		return FactConfidenceObserved
	}
}
