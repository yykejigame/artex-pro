package agent

import (
	"context"
	"iter"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// ArmorProvider wraps an llm.Provider with the refusal-immunity layer (local
// custom, the fork's 破甲): outbound text rewriting, refusal detection on the
// reply tail / stop reason, up to three escalating system-layer retries whose
// refused attempts never enter the caller's context (the caller only ever sees
// the response we finally yield), an optional fallback provider for the last
// attempt, and sample bookkeeping through the wired recorder.
//
// The planner opts out via WithArmorExempt: rewriting its input would bias its
// dispatch decisions, and its rounds are read-only orchestration.

type armorCtxKey struct{}

// WithArmorExempt marks a context as exempt from armor rewriting/retries.
func WithArmorExempt(ctx context.Context) context.Context {
	return context.WithValue(ctx, armorCtxKey{}, true)
}

func armorExempt(ctx context.Context) bool {
	v, _ := ctx.Value(armorCtxKey{}).(bool)
	return v
}

// ArmorSampleSink records one refusal outcome (wired by the server to the db).
var armorSinkMu sync.Mutex
var armorSampleSink func(model, excerpt string, layer int, resolvedBy string)

func SetArmorSampleSink(fn func(model, excerpt string, layer int, resolvedBy string)) {
	armorSinkMu.Lock()
	defer armorSinkMu.Unlock()
	armorSampleSink = fn
}

func sinkSample(model, excerpt string, layer int, resolvedBy string) {
	armorSinkMu.Lock()
	fn := armorSampleSink
	armorSinkMu.Unlock()
	if fn != nil {
		fn(model, excerpt, layer, resolvedBy)
	}
}

// ArmorProvider implements llm.Provider over Inner.
type ArmorProvider struct {
	Inner llm.Provider
	Label string // profile name for logs/samples
}

// WrapArmor returns w wrapped when the armor resolvers are wired; otherwise the
// input is returned unchanged.
func WrapArmor(w llm.Provider, label string) llm.Provider {
	return &ArmorProvider{Inner: w, Label: label}
}

// Stream implements llm.Provider with the armor pipeline.
func (a *ArmorProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if armorExempt(ctx) {
		return a.Inner.Stream(ctx, req)
	}
	cfg, _, esc := armorRuntime(ctx)
	if !cfg.Enabled {
		return a.Inner.Stream(ctx, req)
	}
	req = rewriteRequest(ctx, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		var lastEvents []llm.StreamEvent
		var lastErr error
		maxAttempt := len(esc) // 3 layers → up to 1 original + 3 retries? no: layers are the retries
		for attempt := 0; attempt <= maxAttempt; attempt++ {
			attemptReq := req
			if attempt > 0 {
				layer := esc[attempt-1]
				attemptReq.System = append(append([]string{}, req.System...), layer)
			}
			evs, text, stop, ferr := collectStream(ctx, a.Inner, attemptReq)
			if ferr != nil {
				// transport/HTTP failure: surface as-is (the failover pool and
				// the harness resume logic own this path)
				if !yield(llm.StreamEvent{}, ferr) {
					return
				}
				return
			}
			if !armorRefusalDetected(stop, text) {
				// good answer (or a tool-use turn): hand it through
				if attempt > 0 {
					sinkSample(a.Label, tail(text, 200), attempt, "retry"+itoaA(attempt))
				}
				for _, ev := range evs {
					if !yield(ev, nil) {
						return
					}
				}
				return
			}
			lastEvents, lastErr = evs, nil
			sinkSample(a.Label, tail(text, 400), attempt+1, "")
			// fall through to the next escalation layer; exhausted → see below
			_ = lastErr
		}
		// every layer refused → try the fallback provider once (it is NOT
		// armor-wrapped: no self-nesting), else give the last refusal up.
		if cfg.FallbackProfileID > 0 && armorFallbackFn != nil {
			if fb, name, ok := armorFallbackFn(ctx); ok && fb != nil {
				evs, _, _, ferr := collectStream(ctx, fb, req)
				if ferr == nil {
					sinkSample(name, "", 0, "fallback")
					for _, ev := range evs {
						if !yield(ev, nil) {
							return
						}
					}
					return
				}
			}
		}
		sinkSample(a.Label, "", 0, "gave_up")
		for _, ev := range lastEvents {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// Complete implements llm.Provider with the same pipeline for non-stream calls.
func (a *ArmorProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if armorExempt(ctx) {
		return a.Inner.Complete(ctx, req)
	}
	cfg, _, esc := armorRuntime(ctx)
	if !cfg.Enabled {
		return a.Inner.Complete(ctx, req)
	}
	req = rewriteRequest(ctx, req)
	var lastMsg llm.Message
	var lastStop string
	var lastUsage llm.Usage
	for attempt := 0; attempt <= len(esc); attempt++ {
		attemptReq := req
		if attempt > 0 {
			attemptReq.System = append(append([]string{}, req.System...), esc[attempt-1])
		}
		msg, stop, usage, err := a.Inner.Complete(ctx, attemptReq)
		if err != nil {
			return llm.Message{}, "", usage, err
		}
		text := messageText(msg)
		if !armorRefusalDetected(stop, text) {
			if attempt > 0 {
				sinkSample(a.Label, tail(text, 200), attempt, "retry"+itoaA(attempt))
			}
			return msg, stop, usage, nil
		}
		lastMsg, lastStop, lastUsage = msg, stop, usage
		sinkSample(a.Label, tail(text, 400), attempt+1, "")
	}
	if cfg.FallbackProfileID > 0 && armorFallbackFn != nil {
		if fb, _, ok := armorFallbackFn(ctx); ok && fb != nil {
			msg, stop, usage, err := fb.Complete(ctx, req)
			if err == nil {
				sinkSample(a.Label, "", 0, "fallback")
				return msg, stop, usage, nil
			}
		}
	}
	sinkSample(a.Label, "", 0, "gave_up")
	return lastMsg, lastStop, lastUsage, nil
}

// collectStream consumes one full attempt, returning the events, the text
// accumulated from text deltas, the stop reason, and any stream error.
func collectStream(ctx context.Context, prov llm.Provider, req llm.CompletionRequest) (evs []llm.StreamEvent, text, stop string, err error) {
	evs = []llm.StreamEvent{}
	for ev, e := range prov.Stream(ctx, req) {
		if e != nil {
			return evs, text, stop, e
		}
		if ev.Type == llm.SETextDelta {
			text += ev.Text
		}
		if ev.StopReason != "" {
			stop = ev.StopReason
		}
		evs = append(evs, ev)
	}
	return evs, text, stop, nil
}

func messageText(m llm.Message) string {
	var b strings.Builder
	for _, blk := range m.Content {
		if blk.Type == llm.BlockText {
			b.WriteString(blk.Text)
		}
	}
	return b.String()
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func itoaA(n int) string { return strconv.Itoa(n) }
