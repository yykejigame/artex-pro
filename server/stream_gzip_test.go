package server

import (
	"bufio"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/httpgzip"
)

// The log stream is sent through the middleware chain the router wraps around
// the API, with a client that offers gzip without announcing an event stream
// (the way fetch does, so the request goes through the compression wrapper).
// The stream must stay live: headers out at once, each line delivered while the
// handler is still running, nothing compressed.
func TestStreamLogsThroughTheAPIMiddlewareStaysLive(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key}
	s.applyPasswordVersion(1)
	tok, err := signJWTVersion(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor := logSink.recent(0, 1)
	srv := httptest.NewServer(httpgzip.Middleware(s.securityHeaders(http.HandlerFunc(s.streamLogs))))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/logs/stream?since=%d", srv.URL, cursor), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept-Encoding", "gzip")
	client := srv.Client()
	// Bounds the whole exchange: a wrapper that held the first bytes back would
	// keep Do() waiting until the handler ended, which a log stream never does.
	client.Timeout = 10 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want the event stream", ct)
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" {
		t.Fatalf("Content-Encoding = %q, a stream must reach the client uncompressed", enc)
	}

	const live = "live line through the middleware"
	logSink.add(LogLine{Text: live})
	br := bufio.NewReader(resp.Body)
	deadline := time.Now().Add(3 * time.Second)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading the stream: %v", err)
		}
		if strings.Contains(line, live) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a line logged while the stream was open did not arrive in time; last line: %q", line)
		}
	}
}
