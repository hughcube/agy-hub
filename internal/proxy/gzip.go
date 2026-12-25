package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	MaxReqGzipWireBytes       = 8 * 1024 * 1024
	MaxReqGzipRawBytes        = 16 * 1024 * 1024
	MaxBuiltinJSONBytes       = 4096
	GzipMinBytes              = 512
	GzipMaxPassthroughBytes   = 8 * 1024 * 1024
	ChunkedProbeMaxBytes      = 8 * 1024 * 1024
	ChunkedProbeMaxDuration   = 2 * time.Second
)

var (
	errWireTooLarge         = errors.New("payload_too_large")
	errDecompressedTooLarge = errors.New("decompressed_payload_too_large")
	errInvalidGzip          = errors.New("invalid_gzip_request_body")
)

var compressibleCTPrefixes = []string{
	"application/json",
	"text/",
	"application/javascript",
	"application/x-javascript",
	"image/svg+xml",
	"application/xml",
	"application/manifest+json",
}

var nonStreamingChunkedExactMimes = map[string]bool{
	"application/json":         true,
	"text/html":                true,
	"text/css":                 true,
	"text/javascript":          true,
	"application/javascript":   true,
	"application/x-javascript": true,
	"image/svg+xml":            true,
	"application/xml":          true,
	"text/plain":               true,
	"text/markdown":            true,
}

var streamingPathHints = []string{
	"stream", "subscribe", "watch", "events", "websocket", "sse",
}

// ClientAcceptsGzip parses Accept-Encoding honoring q-values (excludes gzip;q=0).
func ClientAcceptsGzip(ae string) bool {
	if ae == "" {
		return false
	}
	for _, part := range strings.Split(ae, ",") {
		segs := strings.Split(part, ";")
		enc := strings.ToLower(strings.TrimSpace(segs[0]))
		if enc != "gzip" && enc != "x-gzip" {
			continue
		}
		q := 1.0
		for _, p := range segs[1:] {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				if v, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
					q = v
				}
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

func primaryMime(ct string) string {
	if i := strings.IndexByte(ct, ';'); i != -1 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func IsCompressibleContentType(ct string) bool {
	m := primaryMime(ct)
	if m == "" || m == "text/event-stream" {
		return false
	}
	for _, p := range compressibleCTPrefixes {
		if strings.HasPrefix(m, p) {
			return true
		}
	}
	return false
}

func IsNonStreamingChunkedCandidate(ct, path string) bool {
	m := primaryMime(ct)
	if !nonStreamingChunkedExactMimes[m] {
		return false
	}
	lowP := strings.ToLower(path)
	for _, h := range streamingPathHints {
		if strings.Contains(lowP, h) {
			return false
		}
	}
	return true
}

func singleGzipTokenHeader(vals []string) bool {
	var tokens []string
	for _, v := range vals {
		for _, p := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				tokens = append(tokens, t)
			}
		}
	}
	return len(tokens) == 1 && tokens[0] == "gzip"
}

// IsAgyGzipRequest reports whether the request carries strict single-value Content-Encoding: gzip AND X-Agy-Req-Encoding: gzip.
func IsAgyGzipRequest(h http.Header) bool {
	return singleGzipTokenHeader(h.Values("Content-Encoding")) &&
		singleGzipTokenHeader(h.Values("X-Agy-Req-Encoding"))
}

// RequestHasBody reports whether an HTTP request actually carries a body (avoiding Content-Length: 0 synthesis on bodyless GET/HEAD).
func RequestHasBody(r *http.Request) bool {
	if len(r.TransferEncoding) > 0 {
		return true
	}
	if r.ContentLength > 0 {
		return true
	}
	return false
}

// ReadBoundedGzipBody reads wire bytes up to maxWire and decompresses up to maxRaw (Gzip Bomb safe).
func ReadBoundedGzipBody(body io.Reader, maxWire, maxRaw int64) ([]byte, error) {
	if lr, ok := body.(interface{ Len() int }); ok && int64(lr.Len()) > maxWire {
		return nil, errWireTooLarge
	}
	wire, err := io.ReadAll(io.LimitReader(body, maxWire+1))
	if err != nil {
		return nil, errInvalidGzip
	}
	if int64(len(wire)) > maxWire {
		return nil, errWireTooLarge
	}
	if len(wire) == 0 {
		return nil, errInvalidGzip
	}
	gr, err := gzip.NewReader(bytes.NewReader(wire))
	if err != nil {
		return nil, errInvalidGzip
	}
	defer gr.Close()

	raw, err := io.ReadAll(io.LimitReader(gr, maxRaw+1))
	if err != nil {
		return nil, errInvalidGzip
	}
	if int64(len(raw)) > maxRaw {
		return nil, errDecompressedTooLarge
	}
	return raw, nil
}

// ReadBoundedDeflateBody reads wire bytes up to maxWire and decompresses zlib or raw DEFLATE up to maxRaw (bomb-safe).
func ReadBoundedDeflateBody(body io.Reader, maxWire, maxRaw int64) ([]byte, error) {
	if lr, ok := body.(interface{ Len() int }); ok && int64(lr.Len()) > maxWire {
		return nil, errWireTooLarge
	}
	wire, err := io.ReadAll(io.LimitReader(body, maxWire+1))
	if err != nil {
		return nil, errInvalidGzip
	}
	if int64(len(wire)) > maxWire {
		return nil, errWireTooLarge
	}
	if len(wire) == 0 {
		return nil, errInvalidGzip
	}
	if zr, zerr := zlib.NewReader(bytes.NewReader(wire)); zerr == nil {
		// Valid zlib header parsed: do NOT fall back to raw DEFLATE if stream checksum/limit fails.
		raw, rerr := io.ReadAll(io.LimitReader(zr, maxRaw+1))
		_ = zr.Close()
		if rerr != nil {
			return nil, errInvalidGzip
		}
		if int64(len(raw)) > maxRaw {
			return nil, errDecompressedTooLarge
		}
		return raw, nil
	}
	fr := flate.NewReader(bytes.NewReader(wire))
	defer fr.Close()
	raw, err := io.ReadAll(io.LimitReader(fr, maxRaw+1))
	if err != nil {
		return nil, errInvalidGzip
	}
	if int64(len(raw)) > maxRaw {
		return nil, errDecompressedTooLarge
	}
	return raw, nil
}

// ReadBoundedBody reads a plain or agy-gzip request body with strict limits.
func ReadBoundedBody(r *http.Request, maxWire, maxRaw int64) ([]byte, int, string) {
	if IsAgyGzipRequest(r.Header) && RequestHasBody(r) {
		if r.ContentLength > maxWire {
			return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
		}
		raw, err := ReadBoundedGzipBody(r.Body, maxWire, maxRaw)
		if err != nil {
			switch err {
			case errWireTooLarge:
				return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
			case errDecompressedTooLarge:
				return nil, http.StatusRequestEntityTooLarge, "decompressed_payload_too_large"
			default:
				return nil, http.StatusBadRequest, "invalid_gzip_request_body"
			}
		}
		return raw, 0, ""
	}
	if !RequestHasBody(r) {
		return nil, 0, ""
	}
	if r.ContentLength > maxRaw {
		return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRaw+1))
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_request_body"
	}
	if int64(len(raw)) > maxRaw {
		return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
	}
	return raw, 0, ""
}

// MaybeGzipResponseBody compresses body at level 5 when >= GzipMinBytes and smaller than original.
func MaybeGzipResponseBody(body []byte, ct string, acceptGzip bool) ([]byte, bool) {
	if !acceptGzip || len(body) < GzipMinBytes || len(body) > GzipMaxPassthroughBytes {
		return body, false
	}
	if !IsCompressibleContentType(ct) {
		return body, false
	}
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, 5)
	if err != nil {
		return body, false
	}
	if _, err := gw.Write(body); err != nil {
		return body, false
	}
	if err := gw.Close(); err != nil {
		return body, false
	}
	if buf.Len() >= len(body) {
		return body, false
	}
	return buf.Bytes(), true
}

type probeReadResult struct {
	chunk []byte
	err   error
}

// ProbeBodyBoundedOrSpill reads from r up to maxBytes or maxDur using a single reusable reader goroutine.
// If EOF is reached within budget, complete=true and data holds the full payload.
// Otherwise complete=false and data holds all bytes read so far, while restReader yields the exact remaining bytes losslessly.
func ProbeBodyBoundedOrSpill(r io.Reader, maxBytes int, maxDur time.Duration) (data []byte, complete bool, restReader io.Reader, err error) {
	reqCh := make(chan struct{}, 1)
	resCh := make(chan probeReadResult, 1)

	go func() {
		scratch := make([]byte, 32*1024)
		for range reqCh {
			n, rerr := r.Read(scratch)
			var c []byte
			if n > 0 {
				c = make([]byte, n)
				copy(c, scratch[:n])
			}
			resCh <- probeReadResult{chunk: c, err: rerr}
			if rerr != nil {
				return
			}
		}
	}()

	var buf bytes.Buffer
	timer := time.NewTimer(maxDur)
	defer timer.Stop()

	reqCh <- struct{}{}
	for {
		select {
		case res := <-resCh:
			if len(res.chunk) > 0 {
				buf.Write(res.chunk)
			}
			if res.err == io.EOF {
				close(reqCh)
				return buf.Bytes(), true, nil, nil
			}
			if res.err != nil {
				close(reqCh)
				return buf.Bytes(), false, nil, res.err
			}
			if buf.Len() >= maxBytes {
				close(reqCh)
				return buf.Bytes(), false, r, nil
			}
			reqCh <- struct{}{}
		case <-timer.C:
			// Timeout hit while the single reader goroutine is in-flight; close reqCh so it exits right after delivering
			// this chunk, and hand off resCh via spillReader so ZERO bytes are lost.
			close(reqCh)
			bridge := &spillReader{inFlight: resCh, rest: r}
			return buf.Bytes(), false, bridge, nil
		}
	}
}

type spillReader struct {
	inFlight <-chan probeReadResult
	rest     io.Reader
	pending  []byte
	gotLast  bool
	lastErr  error
}

func (s *spillReader) Read(p []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if !s.gotLast {
		s.gotLast = true
		res := <-s.inFlight
		if len(res.chunk) > 0 {
			n := copy(p, res.chunk)
			if n < len(res.chunk) {
				s.pending = res.chunk[n:]
			}
			if res.err != nil {
				s.lastErr = res.err
				return n, nil
			}
			return n, nil
		}
		if res.err != nil {
			return 0, res.err
		}
	}
	if s.lastErr != nil {
		e := s.lastErr
		s.lastErr = nil
		return 0, e
	}
	return s.rest.Read(p)
}
