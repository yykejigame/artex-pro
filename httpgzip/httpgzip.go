// Package httpgzip compresses textual API responses with gzip.
//
// The console lists every task in one JSON document (3.3 MB for 2700 tasks)
// that the server used to send uncompressed. Compressing cuts it to about 6%
// of its size without changing a single byte the client sees after decoding.
//
// It is mounted on the API subtree only. The embedded frontend serves its
// scripts pre-gzipped with one validator per representation and has to stay in
// charge of its own encoding.
package httpgzip

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// gzipLevel trades a little ratio for speed: this handler runs on a workstation
// that may already be under load, and the response is consumed locally.
const gzipLevel = gzip.BestSpeed

// minSize is the smallest body gzip pays for: its framing costs about thirty
// bytes, so anything shorter is sent as is. The leading bytes are held back
// until the body grows past it or the handler finishes.
const minSize = 512

var gzipPool = sync.Pool{New: func() any {
	gz, _ := gzip.NewWriterLevel(io.Discard, gzipLevel)
	return gz
}}

// Middleware wraps next so that textual responses are gzip-encoded when the
// client offers gzip.
//
// The encoding is decided from the first bytes of the body, once it is long
// enough to be worth compressing, because the media type and the buffered
// bytes are only known to the wrapper at that point. Responses that stream or
// hand the connection off are left untouched: a Flush while bytes are still
// held back (the server-sent-events pattern) sends them as they are, and
// WebSocket upgrades and Range requests skip the wrapper entirely.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !offersGzip(r) || bypasses(r) {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w, status: http.StatusOK, pending: []byte{}}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

// offersGzip reports whether the client accepts gzip, honouring an explicit
// "gzip;q=0" refusal.
func offersGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(name, "gzip") {
			continue
		}
		q := 1.0
		for _, param := range strings.Split(params, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(param), "="); strings.EqualFold(k, "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		return q > 0
	}
	return false
}

// bypasses reports whether the request must be answered without the wrapper.
func bypasses(r *http.Request) bool {
	// A range selector, or an If-Range that conditions one, addresses offsets
	// of the encoded representation.
	if r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "" {
		return true
	}
	// An upgrade takes the connection away from http.ResponseWriter, and an
	// event stream has to reach the client chunk by chunk.
	if tokenListContains(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	return tokenListContains(r.Header.Get("Accept"), "text/event-stream")
}

// tokenListContains reports whether a comma-separated header field lists value.
// Parameters after a ";" (a media type's charset) do not count against a match.
func tokenListContains(field, value string) bool {
	for _, item := range strings.Split(field, ",") {
		name, _, _ := strings.Cut(item, ";")
		if strings.EqualFold(strings.TrimSpace(name), value) {
			return true
		}
	}
	return false
}

// gzipWriter holds the status line and the leading bytes of the body back
// until the encoding can be chosen. The optional ResponseWriter interfaces
// the wrapped handlers rely on (Flusher, Hijacker) stay reachable through it.
type gzipWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	// statusSet makes the first WriteHeader count, as it does on the writer
	// being wrapped, where later calls are logged and ignored.
	statusSet bool
	// pending holds the leading bytes while the body is still too short to
	// judge; nil once the encoding has been decided.
	pending []byte
	gz      *gzip.Writer // non-nil while the body is being compressed
}

func (g *gzipWriter) WriteHeader(status int) {
	// Informational statuses (103 Early Hints) are followed by a real one.
	if g.statusSet || (status >= 100 && status < 200) {
		return
	}
	g.status, g.statusSet = status, true
}

func (g *gzipWriter) Write(p []byte) (int, error) {
	if g.pending == nil {
		return g.write(p)
	}
	g.pending = append(g.pending, p...)
	if len(g.pending) < minSize {
		return len(p), nil
	}
	return len(p), g.emit()
}

// Flush sends what the handler has produced so far. While bytes are still held
// back it starts a stream: the client wants data before the handler is done,
// so those bytes go out as they are.
func (g *gzipWriter) Flush() {
	if g.pending != nil {
		_ = g.emit()
	}
	if g.gz != nil {
		_ = g.gz.Flush()
	}
	g.writeHeader()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := g.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("httpgzip: response does not support hijacking")
	}
	// The handler writes the status line itself from here on.
	g.pending, g.wroteHeader = nil, true
	return h.Hijack()
}

// Unwrap lets http.ResponseController reach the underlying writer's optional
// interfaces (deadlines, full duplex) that this wrapper does not forward.
func (g *gzipWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// write sends p through the chosen encoding.
func (g *gzipWriter) write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

// emit decides the encoding from the bytes held back so far and writes them.
func (g *gzipWriter) emit() error {
	body := g.pending
	g.pending = nil
	g.start(body)
	_, err := g.write(body)
	return err
}

// start emits the status line and picks the body encoding from the media type.
func (g *gzipWriter) start(body []byte) {
	h := g.Header()
	// An encoding the handler chose itself (a pre-compressed file, a proxied
	// upstream response) is left alone: gzipping it again would leave the
	// client one layer short of the content.
	//
	// Status is not part of the test: any response may carry a body, and the
	// ones that may not (204, 304) never reach minSize.
	if len(body) >= minSize && h.Get("Content-Encoding") == "" && compressible(h.Get("Content-Type"), body) {
		h.Set("Content-Encoding", "gzip")
		addVary(h, "Accept-Encoding")
		h.Del("Content-Length") // the compressed length is not known up front
		g.writeHeader()
		g.gz = gzipPool.Get().(*gzip.Writer)
		g.gz.Reset(g.ResponseWriter)
		return
	}
	g.writeHeader()
}

func (g *gzipWriter) writeHeader() {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.ResponseWriter.WriteHeader(g.status)
}

// close writes whatever is still held back, finishes the gzip stream and makes
// sure a response without a body still gets its status line.
func (g *gzipWriter) close() {
	if g.pending != nil {
		_ = g.emit()
	}
	if g.gz != nil {
		_ = g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
	g.writeHeader()
}

// compressible reports whether a body of media type ct should be gzipped. Only
// textual types qualify: images, fonts and archives are already compressed,
// and anything unlisted stays byte-for-byte.
func compressible(ct string, p []byte) bool {
	if ct == "" {
		ct = http.DetectContentType(p)
	}
	ct, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(ct)), ";")
	if ct == "text/event-stream" {
		return false
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	switch ct {
	case "application/json", "application/javascript", "application/x-javascript",
		"application/xml", "application/manifest+json", "image/svg+xml":
		return true
	}
	return strings.HasSuffix(ct, "+json") || strings.HasSuffix(ct, "+xml")
}

// addVary adds value to Vary unless it is already listed, so a cache keyed on
// this header never serves the compressed form to a client that cannot decode it.
func addVary(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for _, item := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(item), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}
