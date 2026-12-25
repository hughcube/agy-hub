package proxy

import (
	"bytes"
	"container/list"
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
	"time"

	"github.com/hughcube/agy-hub/internal/assets"
	"github.com/hughcube/agy-hub/internal/probe"
)

const (
	MaxExternalAssetBytes   = 5 * 1024 * 1024
	MaxMemExtProxyEntries   = 256
	MaxMemExtProxyBytes     = 64 * 1024 * 1024
	MaxDiskExtProxyBytes    = 256 * 1024 * 1024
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
		"claude.svg":            "https://www.gstatic.com/antigravity/logos/claude.svg",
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

	decoded := rel
	for round := 0; round < 4; round++ {
		if strings.ContainsAny(decoded, "\\@") {
			return "", "", false, false
		}
		for i := 0; i < len(decoded); i++ {
			if decoded[i] < 0x20 || decoded[i] == 0x7F {
				return "", "", false, false
			}
		}
		for _, seg := range strings.Split(decoded, "/") {
			if seg == ".." {
				return "", "", false, false
			}
		}
		if round == 3 {
			break
		}
		next, err := url.PathUnescape(decoded)
		if err != nil || next == decoded {
			break
		}
		decoded = next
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
		if guessed := guessMimeFromPath(reqPath); strings.HasPrefix(guessed, "font/") {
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

// ExternalAssetProxy caches allowlisted third-party assets locally (memory LRU + disk) with strict MIME & SSRF controls.
type ExternalAssetProxy struct {
	diskDir    string
	envFn      func() map[string]string
	mu         sync.Mutex
	lruList    *list.List
	lruMap     map[string]*list.Element
	memBytes   int64
	lastEvict  time.Time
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
		lruList: list.New(),
		lruMap:  map[string]*list.Element{},
	}
}

func (e *ExternalAssetProxy) cacheKey(remoteURL string) string {
	sum := sha256.Sum256([]byte(remoteURL))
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

func (e *ExternalAssetProxy) getDisk(key string) *extCacheItem {
	if e.diskDir == "" {
		return nil
	}
	metaPath := filepath.Join(e.diskDir, key+".json")
	binPath := filepath.Join(e.diskDir, key+".bin")
	mb, err := os.ReadFile(metaPath)
	if err != nil {
		return nil
	}
	var meta struct {
		CT string `json:"ct"`
	}
	if json.Unmarshal(mb, &meta) != nil || meta.CT == "" {
		return nil
	}
	body, err := os.ReadFile(binPath)
	if err != nil {
		return nil
	}
	var gz []byte
	if IsCompressibleContentType(meta.CT) && len(body) >= GzipMinBytes {
		gz = assets.GzipBest(body)
	}
	it := &extCacheItem{key: key, body: body, gz: gz, ct: meta.CT, size: int64(len(body) + len(gz))}
	e.putMem(it)
	return it
}

func atomicWriteBytes(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (e *ExternalAssetProxy) putDisk(key, ct string, body []byte) {
	if e.diskDir == "" {
		return
	}
	_ = os.MkdirAll(e.diskDir, 0o700)
	metaBytes, _ := json.Marshal(map[string]string{"ct": ct})
	if err := atomicWriteBytes(filepath.Join(e.diskDir, key+".bin"), body); err == nil {
		_ = atomicWriteBytes(filepath.Join(e.diskDir, key+".json"), metaBytes)
	}

	e.mu.Lock()
	shouldEvict := time.Since(e.lastEvict) >= 30*time.Second
	if shouldEvict {
		e.lastEvict = time.Now()
	}
	e.mu.Unlock()
	if shouldEvict {
		go e.evictDisk()
	}
}

func (e *ExternalAssetProxy) evictDisk() {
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
	key := e.cacheKey(remoteURL)
	if it := e.getMem(key); it != nil {
		return it, nil
	}
	if it := e.getDisk(key); it != nil {
		return it, nil
	}

	var env map[string]string
	if e.envFn != nil {
		env = e.envFn()
	}
	client, _, err := probe.BuildExternalHTTPClient(remoteURL, env, 12*time.Second, false)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, remoteURL, nil)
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
		return nil, errors.New("external MIME type disallowed for host")
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxExternalAssetBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxExternalAssetBytes {
		return nil, errors.New("external asset exceeds 5MB limit")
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
}
