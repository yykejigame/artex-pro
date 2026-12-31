package httpgzip

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// bigBody repeats enough JSON to be well past minSize and to compress well.
var bigBody = strings.Repeat(`{"id":"1","goal":"lorem ipsum dolor sit amet"},`, 40)

func decode(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	return string(out)
}

func get(t *testing.T, h http.Handler, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	Middleware(h).ServeHTTP(rec, req)
	return rec
}

func jsonHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	})
}

func TestCompressesLargeJSONWhenOffered(t *testing.T) {
	rec := get(t, jsonHandler(bigBody), map[string]string{"Accept-Encoding": "gzip"})

	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if got := rec.Header().Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("Vary = %q, want Accept-Encoding", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, must be unchanged", got)
	}
	if got := rec.Body.Len(); got >= len(bigBody)/2 {
		t.Fatalf("compressed body has %d bytes, want well under the %d byte original", got, len(bigBody))
	}
	if got := decode(t, rec.Body.Bytes()); got != bigBody {
		t.Fatalf("decoded body differs from the original (%d vs %d bytes)", len(got), len(bigBody))
	}
}

func TestSmallBodyStaysUncompressed(t *testing.T) {
	const body = `{"ok":true}`
	rec := get(t, jsonHandler(body), map[string]string{"Accept-Encoding": "gzip"})
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, gzip framing would make a %d byte body larger", got, len(body))
	}
	if got := rec.Body.String(); got != body {
		t.Fatalf("body = %q, want the original", got)
	}
}

func TestPassesThroughWhenNotOffered(t *testing.T) {
	for _, encoding := range []string{"", "br", "identity", "gzip;q=0"} {
		rec := get(t, jsonHandler(bigBody), map[string]string{"Accept-Encoding": encoding})
		if got := rec.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Accept-Encoding %q: Content-Encoding = %q, want none", encoding, got)
		}
		if got := rec.Body.String(); got != bigBody {
			t.Errorf("Accept-Encoding %q: body was changed", encoding)
		}
	}
	for _, encoding := range []string{"gzip", "GZIP", "br, gzip;q=0.5"} {
		rec := get(t, jsonHandler(bigBody), map[string]string{"Accept-Encoding": encoding})
		if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Accept-Encoding %q: Content-Encoding = %q, want gzip", encoding, got)
		}
	}
}

// Requests whose answer depends on the bytes the handler produces must meet
// the writer the handler was going to get.
func TestSkipsRangeUpgradeAndEventStreamRequests(t *testing.T) {
	cases := map[string][2]string{
		"range":              {"Range", "bytes=0-2"},
		"if-range":           {"If-Range", `"abc123"`},
		"websocket upgrade":  {"Upgrade", "websocket"},
		"upgrade in a list":  {"Upgrade", "keep-alive, WebSocket"},
		"event-stream":       {"Accept", "text/event-stream"},
		"accept with params": {"Accept", "text/event-stream; charset=utf-8"},
	}
	for name, header := range cases {
		var seen http.ResponseWriter
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set(header[0], header[1])
		rec := httptest.NewRecorder()
		Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = w })).ServeHTTP(rec, req)
		if seen != http.ResponseWriter(rec) {
			t.Errorf("%s: handler got a wrapped writer (%T)", name, seen)
		}
	}

	// Offsets address the stored bytes, so a range is served from them as is.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Range", "bytes=0-2")
	rec := httptest.NewRecorder()
	Middleware(jsonHandler(bigBody)).ServeHTTP(rec, req)
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want none for a range request", got)
	}
	if got := rec.Body.String(); got != bigBody {
		t.Fatal("body was changed for a range request")
	}
}

// A handler that already encoded its body has told the client so itself.
func TestLeavesAnEncodingTheHandlerChoseAlone(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(bigBody))
	_ = zw.Close()
	alreadyGzipped := buf.Bytes()

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(alreadyGzipped)
	})
	rec := get(t, h, map[string]string{"Accept-Encoding": "gzip"})
	if got := rec.Body.Bytes(); !bytes.Equal(got, alreadyGzipped) {
		t.Fatalf("body was gzipped a second time: %d bytes on the wire, want the %d the handler wrote", len(got), len(alreadyGzipped))
	}
	if got := decode(t, rec.Body.Bytes()); got != bigBody {
		t.Fatal("decoding once does not give the original content")
	}
}

// A file copy reaches the writer in chunks, none large enough to decide on.
func TestChunksAreCompressedOnceTheyAddUp(t *testing.T) {
	chunk := bytes.Repeat([]byte(`{"n":"chunk of a larger document"},`), 6)
	if len(chunk) >= minSize {
		t.Fatalf("test chunk is %d bytes, it must stay under %d on its own", len(chunk), minSize)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(3*len(chunk)))
		for i := 0; i < 3; i++ {
			if n, err := w.Write(chunk); n != len(chunk) || err != nil {
				t.Errorf("write %d: n=%d err=%v", i, n, err)
			}
		}
	})
	rec := get(t, h, map[string]string{"Accept-Encoding": "gzip"})
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip once the body passed the threshold", got)
	}
	if got := rec.Header().Get("Content-Length"); got != "" {
		t.Fatalf("Content-Length = %q, it would describe the uncompressed body", got)
	}
	if want := strings.Repeat(string(chunk), 3); decode(t, rec.Body.Bytes()) != want {
		t.Fatal("decoded body is not the concatenation of the chunks")
	}
}

// The stream is fetched without an event-stream Accept header, so it does go
// through the wrapper and has to rely on the Flush.
func TestStreamFlushedEarlyIsDeliveredAsIs(t *testing.T) {
	first := make(chan struct{})
	release := sync.OnceFunc(func() { close(first) })
	defer release()
	srv := httptest.NewServer(Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-first // the client must have the first chunk while we are still running
		_, _ = io.WriteString(w, "data: second\n\n")
	})))
	defer srv.Close()

	// A wrapper that held the chunk back would never answer, so the read is
	// bounded instead of hanging the whole test run.
	client := srv.Client()
	client.Timeout = 10 * time.Second
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want none for a stream", got)
	}
	br := bufio.NewReader(resp.Body)
	// The handler is still blocked on `first`, so this line can only arrive
	// because the Flush went through to the client as is.
	line, err := br.ReadString('\n')
	if err != nil || line != "data: first\n" {
		release()
		t.Fatalf("first chunk not delivered on its own: err=%v line=%q", err, line)
	}
	release()
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if got := line + string(rest); got != "data: first\n\ndata: second\n\n" {
		t.Fatalf("stream body = %q", got)
	}
}

func TestFirstWriteHeaderWins(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTeapot)
		w.WriteHeader(http.StatusOK)
	})
	rec := get(t, h, map[string]string{"Accept-Encoding": "gzip"})
	if rec.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want the first one (%d)", rec.Code, http.StatusTeapot)
	}
}

// Streams that run for minutes clear the write deadline through a
// ResponseController, which has to find its way past the wrapper.
func TestResponseControllerReachesTheUnderlyingWriter(t *testing.T) {
	srv := httptest.NewServer(Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
			t.Errorf("SetWriteDeadline through the wrapper: %v", err)
		}
		_, _ = io.WriteString(w, "data: hello\n\n")
	})))
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "data: hello\n\n" {
		t.Fatalf("body = %q, err = %v", body, err)
	}
}

func TestBodylessResponsesKeepTheirStatus(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified, http.StatusFound} {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) })
		rec := get(t, h, map[string]string{"Accept-Encoding": "gzip"})
		if rec.Code != status {
			t.Errorf("status = %d, want %d", rec.Code, status)
		}
		if rec.Body.Len() != 0 || rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("status %d: body=%q Content-Encoding=%q, want an empty uncompressed body", status, rec.Body.String(), rec.Header().Get("Content-Encoding"))
		}
	}
	// An error body is compressed like any other and keeps its status.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, bigBody)
	})
	rec := get(t, h, map[string]string{"Accept-Encoding": "gzip"})
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("error response: status=%d encoding=%q, want 400 and gzip", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, rec.Body.Bytes()); got != bigBody {
		t.Fatal("error body changed on the way through")
	}
}

// hijackable is a ResponseWriter whose connection can be taken over; it also
// notes every status line written after it.
type hijackable struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	statuses []int
}

func (h *hijackable) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func (h *hijackable) WriteHeader(status int) {
	h.statuses = append(h.statuses, status)
	h.ResponseRecorder.WriteHeader(status)
}

func TestHijackReachesTheUnderlyingWriter(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	rec := &hijackable{ResponseRecorder: httptest.NewRecorder(), conn: server}

	// No Upgrade header, so the request goes through the wrapper.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	hijacked := false
	Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _, err := w.(http.Hijacker).Hijack()
		hijacked = err == nil
	})).ServeHTTP(rec, req)

	if !hijacked {
		t.Fatal("handler could not hijack through the wrapper")
	}
	if len(rec.statuses) != 0 {
		t.Fatalf("wrapper wrote status lines %v over the hijacked connection", rec.statuses)
	}
}

func TestCompressible(t *testing.T) {
	js := []byte(`const a = {"x":1}; console.log(a); // comment`)
	cases := map[string]bool{
		"application/json":                 true,
		"application/json; charset=utf-8":  true,
		"application/manifest+json":        true,
		"application/vnd.api+json":         true,
		"application/json-patch+json":      true,
		"application/javascript":           true,
		"text/javascript":                  true,
		"text/html; charset=utf-8":         true,
		"text/css":                         true,
		"image/svg+xml":                    true,
		"text/event-stream; charset=utf-8": false,
		"text/event-stream":                false,
		"application/octet-stream":         false,
		"image/png":                        false,
		"font/woff2":                       false,
		"application/zip":                  false,
		"application/grpc-web+proto":       false,
		"":                                 true, // sniffed from the script
	}
	for ct, want := range cases {
		if got := compressible(ct, js); got != want {
			t.Errorf("compressible(%q) = %v, want %v", ct, got, want)
		}
	}
	png := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, bytes.Repeat([]byte{0}, 16)...)
	if compressible("", png) {
		t.Error("a sniffed PNG must not be compressed")
	}
}

func TestAddVaryKeepsExistingValues(t *testing.T) {
	h := http.Header{"Vary": []string{"Origin"}}
	addVary(h, "Accept-Encoding")
	addVary(h, "accept-encoding")
	if got := strings.Join(h.Values("Vary"), "|"); got != "Origin|Accept-Encoding" {
		t.Fatalf("Vary = %q, want Origin|Accept-Encoding", got)
	}
}
