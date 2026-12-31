package proxy

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hughcube/agy-hub/internal/assets"
	"github.com/hughcube/agy-hub/internal/fsguard"
	"github.com/hughcube/agy-hub/internal/probe"
)

const (
	MaxExternalAssetBytes = 5 * 1024 * 1024
	MaxMemExtProxyEntries = 256
	MaxMemExtProxyBytes   = 64 * 1024 * 1024
	MaxDiskExtProxyBytes  = 256 * 1024 * 1024
	maxInflightExt        = 8
)

var (
	// ErrInvalidExtMIME indicates the upstream Content-Type is disallowed for the target host.
	ErrInvalidExtMIME = errors.New("external MIME type disallowed for host")
	// ErrExtTooLarge indicates the external asset exceeds MaxExternalAssetBytes.
	ErrExtTooLarge = errors.New("external asset exceeds 5MB limit")
	// ErrExtEmptyBody indicates the external asset returned a zero-byte response body.
	ErrExtEmptyBody = errors.New("external asset body is empty")
)

var (
	AllowedExternalHosts = []string{
		"www.gstatic.com",
		"fonts.gstatic.com",
		"lh3.googleusercontent.com",
		"lh4.googleusercontent.com",
		"lh5.googleusercontent.com",
		"lh6.googleusercontent.com",
	}
	BlockedExternalHosts = []string{
		"csp.withgoogle.com",
		"feedback-pa.googleapis.com",
		"apis.google.com",
	}

	allowedExtHostSet = func() map[string]bool {
		m := make(map[string]bool, len(AllowedExternalHosts))
		for _, h := range AllowedExternalHosts {
			m[h] = true
		}
		return m
	}()

	lhImageMimes = map[string]bool{
		"image/png":  true,
		"image/jpeg": true,
		"image/webp": true,
		"image/gif":  true,
	}
	fontMimeExact = map[string]bool{
		"font/woff2":                    true,
		"font/woff":                     true,
		"font/ttf":                      true,
		"font/otf":                      true,
		"font/sfnt":                     true,
		"application/font-woff":         true,
		"application/font-woff2":        true,
		"application/x-font-woff":       true,
		"application/x-font-ttf":        true,
		"application/x-font-opentype":   true,
		"application/vnd.ms-fontobject": true,
	}
	gstaticImageMimes = map[string]bool{
		"image/png":                true,
		"image/jpeg":               true,
		"image/webp":               true,
		"image/gif":                true,
		"image/svg+xml":            true,
		"image/x-icon":             true,
		"image/vnd.microsoft.icon": true,
		"image/avif":               true,
	}
	gstaticCodeMimes = map[string]bool{
		"text/css":                 true,
		"text/javascript":          true,
		"application/javascript":   true,
		"application/x-javascript": true,
	}
	gstaticJSMimes = map[string]bool{
		"text/javascript":          true,
		"application/javascript":   true,
		"application/x-javascript": true,
	}
	// Restrict same-origin JS proxying on www.gstatic.com strictly to known static JS library prefixes
	// so arbitrary scripts hosted elsewhere on gstatic cannot be loaded as same-origin gadgets.
	gstaticAllowedJSPrefixes = []string{
		"/charts/",
		"/external_hosted/",
	}

	subAssetRewritePairs = [][2]string{
		{"https://www.gstatic.com/charts/", "/__agy_ext_raw/www.gstatic.com/charts/"},
		{"http://www.gstatic.com/charts/", "/__agy_ext_raw/www.gstatic.com/charts/"},
		{"//www.gstatic.com/charts/", "/__agy_ext_raw/www.gstatic.com/charts/"},
		{"https://www.gstatic.com/external_hosted/", "/__agy_ext_raw/www.gstatic.com/external_hosted/"},
		{"http://www.gstatic.com/external_hosted/", "/__agy_ext_raw/www.gstatic.com/external_hosted/"},
		{"//www.gstatic.com/external_hosted/", "/__agy_ext_raw/www.gstatic.com/external_hosted/"},
		{"https://fonts.gstatic.com/s/", "/__agy_ext_raw/fonts.gstatic.com/s/"},
		{"http://fonts.gstatic.com/s/", "/__agy_ext_raw/fonts.gstatic.com/s/"},
		{"//fonts.gstatic.com/s/", "/__agy_ext_raw/fonts.gstatic.com/s/"},
		{"https://www.gstatic.com/images/", "/__agy_ext_raw/www.gstatic.com/images/"},
		{"//www.gstatic.com/images/", "/__agy_ext_raw/www.gstatic.com/images/"},
		{"https://www.gstatic.com/antigravity/", "/__agy_ext_raw/www.gstatic.com/antigravity/"},
		{"//www.gstatic.com/antigravity/", "/__agy_ext_raw/www.gstatic.com/antigravity/"},
		{"https://lh3.googleusercontent.com/", "/__agy_ext_raw/lh3.googleusercontent.com/"},
		{"https://lh4.googleusercontent.com/", "/__agy_ext_raw/lh4.googleusercontent.com/"},
		{"https://lh5.googleusercontent.com/", "/__agy_ext_raw/lh5.googleusercontent.com/"},
		{"https://lh6.googleusercontent.com/", "/__agy_ext_raw/lh6.googleusercontent.com/"},
	}

	LocalizedExternalAssets = map[string]string{
		"gemini-model-icon.png": "https://www.gstatic.com/antigravity/logos/gemini-model-icon.png",
		"claude.svg":            "https://www.gstatic.com/vertexaisearch/icons/svg/claude.svg",
	}

	rewriteExtURLRe = regexp.MustCompile(`https://(www\.gstatic\.com|fonts\.gstatic\.com|lh[3-6]\.googleusercontent\.com)(/[^"'\\\s<>)]*)`)
)

// RewriteExternalURLsInJSON localizes allowlisted external URLs inside GetUserStatus JSON responses.
func RewriteExternalURLsInJSON(body []byte) []byte {
	out := body
	for name, remote := range LocalizedExternalAssets {
		out = bytes.ReplaceAll(out, []byte(remote), []byte("/__agy_assets/"+name))
	}
	return rewriteExtURLRe.ReplaceAll(out, []byte("/__agy_ext_raw/$1$2"))
}

// unescapeStrict decodes %XX escapes and rejects any malformed percent escape (e.g. %ZZ or trailing %).
func unescapeStrict(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) {
				return "", false
			}
			hi := fromHex(s[i+1])
			lo := fromHex(s[i+2])
			if hi < 0 || lo < 0 {
				return "", false
			}
			b.WriteByte(byte(hi<<4 | lo))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

func fromHex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func hasTraversalOrUnsafeChars(decoded string) bool {
	if strings.ContainsAny(decoded, "\\@") {
		return true
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7F {
			return true
		}
	}
	pathPart := decoded
	if q := strings.IndexByte(pathPart, '?'); q >= 0 {
		pathPart = pathPart[:q]
	}
	for _, seg := range strings.Split(pathPart, "/") {
		if seg == ".." {
			return true
		}
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ParseExtRawTarget validates /__agy_ext_raw/<host>/<path> against SSRF, path traversal, and control chars.
func ParseExtRawTarget(rawPath, rawQuery string) (host, remoteURL string, isImage bool, ok bool) {
	const prefix = "/__agy_ext_raw/"
	if !strings.HasPrefix(rawPath, prefix) {
		return "", "", false, false
	}
	rest := rawPath[len(prefix):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", false, false
	}
	host = strings.ToLower(rest[:slash])
	if !allowedExtHostSet[host] {
		return "", "", false, false
	}
	rel := rest[slash:]
	if len(rel) <= 1 {
		return "", "", false, false
	}
	fullCheck := rel
	if rawQuery != "" {
		fullCheck += "?" + rawQuery
	}
	for i := 0; i < len(fullCheck); i++ {
		b := fullCheck[i]
		if b < 0x21 || b > 0x7E || b == '#' || b == '\\' || b == '@' {
			return "", "", false, false
		}
	}

	if rawQuery != "" {
		if _, qok := unescapeStrict(rawQuery); !qok {
			return "", "", false, false
		}
	}

	decoded := rel
	converged := false
	for round := 0; round < 8; round++ {
		if hasTraversalOrUnsafeChars(decoded) {
			return "", "", false, false
		}
		next, okEsc := unescapeStrict(decoded)
		if !okEsc {
			return "", "", false, false
		}
		if next == decoded {
			converged = true
			break
		}
		decoded = next
	}
	if !converged || hasTraversalOrUnsafeChars(decoded) {
		return "", "", false, false
	}

	remoteURL = "https://" + host + rel
	if rawQuery != "" {
		remoteURL += "?" + rawQuery
	}
	ext := strings.ToLower(path.Ext(rel))
	isImage = strings.HasPrefix(host, "lh") || ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".webp" || ext == ".gif" || ext == ".svg" || ext == ".ico" || ext == ".avif"
	return host, remoteURL, isImage, true
}

func guessMimeFromPath(p string) string {
	switch strings.ToLower(path.Ext(p)) {
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".ttf":
		return "font/ttf"
	case ".otf":
		return "font/otf"
	case ".eot":
		return "application/vnd.ms-fontobject"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".avif":
		return "image/avif"
	case ".css":
		return "text/css"
	case ".js", ".mjs":
		return "text/javascript"
	default:
		return ""
	}
}

func normalizeAndCheckExtMime(host, ct, reqPath string) (string, bool) {
	for i := 0; i < len(ct); i++ {
		if ct[i] < 0x20 || ct[i] >= 0x7F {
			return "", false
		}
	}
	m := primaryMime(ct)
	if m == "image/svg" {
		m = "image/svg+xml"
	}
	if m == "application/octet-stream" {
		if guessed := guessMimeFromPath(reqPath); strings.HasPrefix(guessed, "font/") || fontMimeExact[guessed] {
			m = guessed
		}
	}
	if strings.HasPrefix(host, "lh") {
		return m, lhImageMimes[m]
	}
	if host == "fonts.gstatic.com" {
		return m, fontMimeExact[m]
	}
	if host == "www.gstatic.com" {
		if gstaticJSMimes[m] {
			if _, unsafe := hasUnsafeEncodedPath(reqPath); unsafe {
				return "", false
			}
			allowedPrefix := false
			for _, p := range gstaticAllowedJSPrefixes {
				if strings.HasPrefix(reqPath, p) {
					allowedPrefix = true
					break
				}
			}
			if !allowedPrefix {
				return "", false
			}
		}
		return m, gstaticCodeMimes[m] || gstaticImageMimes[m] || fontMimeExact[m]
	}
	return "", false
}

type extCacheItem struct {
	key  string
	body []byte
	gz   []byte
	ct   string
	size int64
}

type sfCall struct {
	done chan struct{}
	val  any
	err  error
}

type sfGroup struct {
	mu sync.Mutex
	m  map[string]*sfCall
}

func (g *sfGroup) Do(key string, fn func() (any, error)) (val any, err error) {
	return g.DoContext(context.Background(), key, fn)
}

// DoContext deduplicates concurrent calls by key while letting individual callers abort cleanly on ctx.Done()
// without cancelling the shared in-flight fetch for sibling waiters.
func (g *sfGroup) DoContext(ctx context.Context, key string, fn func() (any, error)) (any, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*sfCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &sfCall{done: make(chan struct{})}
	g.m[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				c.err = fmt.Errorf("singleflight panic: %v", r)
				c.val = nil
			}
			g.mu.Lock()
			delete(g.m, key)
			g.mu.Unlock()
			close(c.done)
		}()
		c.val, c.err = fn()
	}()

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ExternalAssetProxy caches allowlisted third-party assets locally (memory LRU + disk) with strict MIME & SSRF controls.
type ExternalAssetProxy struct {
	diskDir      string
	envFn        func() map[string]string
	baseCtx      context.Context
	mu           sync.Mutex
	diskMu       sync.RWMutex
	lruList               *list.List
	lruMap                map[string]*list.Element
	memBytes              int64
	lastEvict             time.Time
	diskWrittenSinceEvict int64
	closed                bool
	evicting              atomic.Bool
	evictWG               sync.WaitGroup
	sf                    sfGroup
	semOnce      sync.Once
	sem          chan struct{}
	httpClientFn func(remoteURL string) (*http.Client, error)
}

func NewExternalAssetProxy(assetsCacheDir string, envFn func() map[string]string) *ExternalAssetProxy {
	dir := ""
	if assetsCacheDir != "" {
		dir = filepath.Join(assetsCacheDir, "ext_proxy")
		_ = os.MkdirAll(dir, 0o700)
	}
	return &ExternalAssetProxy{
		diskDir: dir,
		envFn:   envFn,
		baseCtx: context.Background(),
		lruList: list.New(),
		lruMap:  map[string]*list.Element{},
		sem:     make(chan struct{}, maxInflightExt),
	}
}

// SetBaseContext binds shared outbound external fetches to the proxy server shutdown context.
func (e *ExternalAssetProxy) SetBaseContext(ctx context.Context) {
	if ctx != nil {
		e.mu.Lock()
		e.baseCtx = ctx
		e.mu.Unlock()
	}
}

func (e *ExternalAssetProxy) getBaseContext() context.Context {
	e.mu.Lock()
	ctx := e.baseCtx
	e.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (e *ExternalAssetProxy) ensureSem() chan struct{} {
	e.semOnce.Do(func() {
		if e.sem == nil {
			e.sem = make(chan struct{}, maxInflightExt)
		}
	})
	return e.sem
}

const extCacheSchemaVersion = "v2:"

func (e *ExternalAssetProxy) cacheKey(remoteURL string) string {
	sum := sha256.Sum256([]byte(extCacheSchemaVersion + remoteURL))
	return hex.EncodeToString(sum[:])[:32]
}

func (e *ExternalAssetProxy) getMem(key string) *extCacheItem {
	e.mu.Lock()
	defer e.mu.Unlock()
	if el, ok := e.lruMap[key]; ok {
		e.lruList.MoveToFront(el)
		return el.Value.(*extCacheItem)
	}
	return nil
}

func (e *ExternalAssetProxy) putMem(it *extCacheItem) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if el, ok := e.lruMap[it.key]; ok {
		old := el.Value.(*extCacheItem)
		e.memBytes -= old.size
		el.Value = it
		e.memBytes += it.size
		e.lruList.MoveToFront(el)
	} else {
		el := e.lruList.PushFront(it)
		e.lruMap[it.key] = el
		e.memBytes += it.size
	}
	for e.lruList.Len() > MaxMemExtProxyEntries || e.memBytes > MaxMemExtProxyBytes {
		back := e.lruList.Back()
		if back == nil {
			break
		}
		old := back.Value.(*extCacheItem)
		e.lruList.Remove(back)
		delete(e.lruMap, old.key)
		e.memBytes -= old.size
	}
}

func (e *ExternalAssetProxy) getDisk(key, host, remoteURL string) *extCacheItem {
	if e.diskDir == "" {
		return nil
	}
	metaPath := filepath.Join(e.diskDir, key+".json")
	binPath := filepath.Join(e.diskDir, key+".bin")
	e.diskMu.RLock()
	mb, err := fsguard.ReadRegularFileNoFollow(metaPath, 64*1024)
	if err != nil {
		e.diskMu.RUnlock()
		return nil
	}
	var meta struct {
		CT   string `json:"ct"`
		MIME string `json:"mime"`
	}
	if json.Unmarshal(mb, &meta) != nil {
		e.diskMu.RUnlock()
		return nil
	}
	rawCT := meta.CT
	if rawCT == "" {
		rawCT = meta.MIME
	}
	if rawCT == "" {
		e.diskMu.RUnlock()
		return nil
	}
	u, _ := url.Parse(remoteURL)
	reqPath := ""
	if u != nil {
		reqPath = u.Path
	}
	ct, allowed := normalizeAndCheckExtMime(host, rawCT, reqPath)
	if !allowed {
		e.diskMu.RUnlock()
		return nil
	}
	body, err := fsguard.ReadRegularFileNoFollow(binPath, MaxExternalAssetBytes)
	e.diskMu.RUnlock()
	if err != nil || len(body) == 0 {
		return nil
	}
	var gz []byte
	if IsCompressibleContentType(ct) && len(body) >= GzipMinBytes {
		gz = assets.GzipBest(body)
	}
	it := &extCacheItem{key: key, body: body, gz: gz, ct: ct, size: int64(len(body) + len(gz))}
	e.putMem(it)
	return it
}

func atomicWriteBytes(path string, data []byte) error {
	return fsguard.AtomicWriteFile(path, data, 0o600)
}

func (e *ExternalAssetProxy) putDisk(key, ct string, body []byte) {
	if e.diskDir == "" {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	metaBytes, _ := json.Marshal(map[string]string{"ct": ct})
	e.diskMu.Lock()
	e.mu.Lock()
	isClosed := e.closed
	e.mu.Unlock()
	if !isClosed {
		_ = os.MkdirAll(e.diskDir, 0o700)
		if err := atomicWriteBytes(filepath.Join(e.diskDir, key+".bin"), body); err == nil {
			_ = atomicWriteBytes(filepath.Join(e.diskDir, key+".json"), metaBytes)
		}
	}
	e.diskMu.Unlock()
	if isClosed {
		return
	}

	e.mu.Lock()
	e.diskWrittenSinceEvict += int64(len(body) + len(metaBytes))
	shouldEvict := !e.closed && (time.Since(e.lastEvict) >= 30*time.Second || e.diskWrittenSinceEvict >= MaxDiskExtProxyBytes/4)
	spawnEvict := false
	if shouldEvict && e.evicting.CompareAndSwap(false, true) {
		e.lastEvict = time.Now()
		e.diskWrittenSinceEvict = 0
		// Add to evictWG while holding e.mu so Close() cannot race Wait() against Add(1).
		e.evictWG.Add(1)
		spawnEvict = true
	}
	e.mu.Unlock()
	if spawnEvict {
		go func() {
			defer e.evictWG.Done()
			defer e.evicting.Store(false)
			e.evictDisk()
		}()
	}
}

// Close marks the proxy closed and waits for any in-flight disk write or background eviction to finish.
func (e *ExternalAssetProxy) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.evictWG.Wait()
	// Drain any in-flight putDisk write that passed the initial closed check before diskMu.
	e.diskMu.Lock()
	e.diskMu.Unlock()
}

func (e *ExternalAssetProxy) evictDisk() {
	if e.diskDir == "" {
		return
	}
	e.diskMu.Lock()
	defer e.diskMu.Unlock()
	entries, err := os.ReadDir(e.diskDir)
	if err != nil {
		return
	}
	type pairEntry struct {
		base  string
		mtime time.Time
		size  int64
	}
	pairs := map[string]*pairEntry{}
	var total int64
	for _, de := range entries {
		if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		ext := filepath.Ext(de.Name())
		if ext != ".bin" && ext != ".json" {
			continue
		}
		base := strings.TrimSuffix(de.Name(), ext)
		p := pairs[base]
		if p == nil {
			p = &pairEntry{base: base, mtime: info.ModTime()}
			pairs[base] = p
		}
		if info.ModTime().After(p.mtime) {
			p.mtime = info.ModTime()
		}
		p.size += info.Size()
		total += info.Size()
	}
	if total <= MaxDiskExtProxyBytes {
		return
	}
	list := make([]*pairEntry, 0, len(pairs))
	for _, p := range pairs {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].mtime.Before(list[j].mtime) })
	for _, p := range list {
		if total <= MaxDiskExtProxyBytes*8/10 {
			break
		}
		_ = os.Remove(filepath.Join(e.diskDir, p.base+".json"))
		_ = os.Remove(filepath.Join(e.diskDir, p.base+".bin"))
		total -= p.size
	}
}

// Fetch retrieves an allowlisted external resource (from memory/disk cache or outbound via configured proxy env).
func (e *ExternalAssetProxy) Fetch(host, remoteURL string) (*extCacheItem, error) {
	return e.FetchContext(context.Background(), host, remoteURL)
}

// FetchContext retrieves an allowlisted external resource while letting the caller cancel its wait cleanly
// and binding the shared outbound fetch to the server shutdown context.
func (e *ExternalAssetProxy) FetchContext(ctx context.Context, host, remoteURL string) (*extCacheItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	key := e.cacheKey(remoteURL)
	if it := e.getMem(key); it != nil {
		return it, nil
	}

	v, err := e.sf.DoContext(ctx, remoteURL, func() (any, error) {
		if it := e.getMem(key); it != nil {
			return it, nil
		}
		if it := e.getDisk(key, host, remoteURL); it != nil {
			return it, nil
		}

		baseCtx := e.getBaseContext()
		sem := e.ensureSem()
		timer := time.NewTimer(12 * time.Second)
		select {
		case sem <- struct{}{}:
			timer.Stop()
			defer func() { <-sem }()
		case <-baseCtx.Done():
			timer.Stop()
			return nil, baseCtx.Err()
		case <-timer.C:
			return nil, errors.New("external asset semaphore saturated")
		}

		fetchCtx, cancel := context.WithTimeout(baseCtx, 12*time.Second)
		defer cancel()

		var client *http.Client
		var err error
		if e.httpClientFn != nil {
			client, err = e.httpClientFn(remoteURL)
		} else {
			var env map[string]string
			if e.envFn != nil {
				env = e.envFn()
			}
			client, _, err = probe.BuildExternalHTTPClient(remoteURL, env, 12*time.Second, false)
		}
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()

		req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, remoteURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", probe.DefaultExternalUA)
		req.Header.Set("Accept-Encoding", "identity")

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("upstream external status %d", resp.StatusCode)
		}
		u, _ := url.Parse(remoteURL)
		reqPath := ""
		if u != nil {
			reqPath = u.Path
		}
		ct, allowed := normalizeAndCheckExtMime(host, resp.Header.Get("Content-Type"), reqPath)
		if !allowed {
			return nil, ErrInvalidExtMIME
		}

		var body []byte
		ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		switch ce {
		case "gzip", "x-gzip":
			body, err = ReadBoundedGzipBody(resp.Body, MaxExternalAssetBytes, MaxExternalAssetBytes)
			if err != nil {
				if errors.Is(err, errWireTooLarge) || errors.Is(err, errDecompressedTooLarge) {
					return nil, ErrExtTooLarge
				}
				return nil, err
			}
		case "", "identity":
			body, err = io.ReadAll(io.LimitReader(resp.Body, MaxExternalAssetBytes+1))
			if err != nil {
				return nil, err
			}
			if len(body) > MaxExternalAssetBytes {
				return nil, ErrExtTooLarge
			}
		default:
			return nil, fmt.Errorf("unsupported external Content-Encoding %q", ce)
		}
		if len(body) == 0 {
			return nil, ErrExtEmptyBody
		}

		// Sub-asset URL localization & minification
		if gstaticCodeMimes[ct] {
			s := string(body)
			for _, pair := range subAssetRewritePairs {
				s = strings.ReplaceAll(s, pair[0], pair[1])
			}
			body = []byte(s)
			if ct == "text/css" {
				body = assets.MinifyCSS(body)
			}
		} else if ct == "image/svg+xml" {
			body = assets.MinifySVG(body)
		}

		var gz []byte
		if IsCompressibleContentType(ct) && len(body) >= GzipMinBytes {
			gz = assets.GzipBest(body)
		}
		it := &extCacheItem{key: key, body: body, gz: gz, ct: ct, size: int64(len(body) + len(gz))}
		e.putMem(it)
		e.putDisk(key, ct, body)
		return it, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*extCacheItem), nil
}
