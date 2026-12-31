package server

import (
	"errors"
	"strings"
)

// See agent/zz_pro_compat.go: compat for helpers the Pro 0.4.12 vendored norma has
// and our norma v0.4.13 lacks.
var errContextOverflowLocal = errors.New("llm context overflow (local budget)")

func isContextOverflow(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errContextOverflowLocal) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, k := range []string{"context limit", "context length", "context_length", "maximum context", "exceed", "too long", "too many tokens", "input tokens exceed", "reduce the length", "prompt is too long", "token limit"} {
		if strings.Contains(s, k) { return true }
	}
	return false
}
