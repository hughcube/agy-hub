package assets

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivacyGuardMinificationAndGzip(t *testing.T) {
	cache := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"csp.withgoogle.com"}, "")
	raw, gz, sha12 := cache.Get()
	if len(raw) == 0 || len(gz) == 0 || len(sha12) != 12 {
		t.Fatalf("invalid privacy_guard compile output: raw=%d gz=%d sha12=%q", len(raw), len(gz), sha12)
	}
	if len(gz) >= len(raw) {
		t.Fatalf("expected gzipped privacy_guard to be smaller than raw (%d vs %d)", len(gz), len(raw))
	}
	if strings.Contains(string(raw), "__AGY_ALLOWED_HOSTS__") || strings.Contains(string(raw), "</script") {
		t.Fatalf("template placeholder or unsafe </script remained in compiled privacy_guard.js")
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	dec, err := io.ReadAll(gr)
	if err != nil || !bytes.Equal(dec, raw) {
		t.Fatalf("gzip roundtrip mismatch")
	}
}

func TestOriginalIconsGenerated(t *testing.T) {
	svg, h1 := FaviconSVG()
	png1, h2 := AppleTouchPNG()
	png2, h3 := LogoPNG()
	man, h4 := ManifestJSON()
	if len(svg) == 0 || len(h1) != 8 || !bytes.Contains(svg, []byte("<svg")) {
		t.Fatal("invalid favicon svg")
	}
	if !bytes.HasPrefix(png1, []byte{0x89, 'P', 'N', 'G'}) || len(h2) != 8 {
		t.Fatal("invalid apple-touch-icon png")
	}
	if !bytes.HasPrefix(png2, []byte{0x89, 'P', 'N', 'G'}) || len(h3) != 8 {
		t.Fatal("invalid logo png")
	}
	if !bytes.Contains(man, []byte("Antigravity Hub")) || len(h4) != 8 {
		t.Fatal("invalid manifest")
	}
}

func TestPrivacyGuardHotReloadPreservesValidCacheOnBadOverride(t *testing.T) {
	dir := t.TempDir()
	ovr := filepath.Join(dir, "privacy_guard.js")
	validV1 := `function guardCheck(h){var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__,v=1;return A.indexOf(h)>=0&&B.indexOf(h)<0;}function guardLog(x){var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__;return A.length+B.length+x;}` + strings.Repeat("/* pad */\n", 20)
	if err := os.WriteFile(ovr, []byte(validV1), 0o600); err != nil {
		t.Fatal(err)
	}

	cache := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"csp.withgoogle.com"}, ovr)
	raw1, gz1, sha1 := cache.Get()
	if !strings.Contains(string(raw1), "www.gstatic.com") || len(gz1) == 0 || len(sha1) != 12 {
		t.Fatalf("unexpected initial valid compile: raw=%q sha=%q", string(raw1), sha1)
	}

	// Overwrite with corrupt file missing __AGY_BLOCKED_HOSTS__ (ensure distinct size and mtime).
	badContent := `var broken = __AGY_ALLOWED_HOSTS__;`
	if err := os.WriteFile(ovr, []byte(badContent), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(ovr, future, future)

	rawBad, gzBad, shaBad := cache.Get()
	if !bytes.Equal(rawBad, raw1) || !bytes.Equal(gzBad, gz1) || shaBad != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on missing placeholder; got raw=%q sha=%q", string(rawBad), shaBad)
	}

	// Overwrite with empty file -> still preserves last valid cache.
	if err := os.WriteFile(ovr, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future2 := future.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future2, future2)
	rawEmpty, _, shaEmpty := cache.Get()
	if !bytes.Equal(rawEmpty, raw1) || shaEmpty != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on empty file")
	}

	// Overwrite with syntactically broken JS that still contains both placeholders -> must preserve last valid cache.
	syntaxErr := `var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__; function (`
	if err := os.WriteFile(ovr, []byte(syntaxErr), 0o600); err != nil {
		t.Fatal(err)
	}
	future25 := future2.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future25, future25)
	rawSyn, _, shaSyn := cache.Get()
	if !bytes.Equal(rawSyn, raw1) || shaSyn != sha1 {
		t.Fatalf("expected previous valid cache to be preserved on JS syntax error, got raw=%q", string(rawSyn))
	}

	// Restore valid override with new version containing literal </script> inside a string -> hot-reloads cleanly and escapes </script.
	validV2 := `var A=__AGY_ALLOWED_HOSTS__,B=__AGY_BLOCKED_HOSTS__,v=2,extra="ok</script>";`
	if err := os.WriteFile(ovr, []byte(validV2), 0o600); err != nil {
		t.Fatal(err)
	}
	future3 := future25.Add(2 * time.Second)
	_ = os.Chtimes(ovr, future3, future3)
	raw2, _, sha2 := cache.Get()
	if sha2 == sha1 || !strings.Contains(string(raw2), "extra") {
		t.Fatalf("expected hot-reload to pick up valid v2 override, got raw=%q sha=%q", string(raw2), sha2)
	}
	if bytes.Contains(bytes.ToLower(raw2), []byte("</script")) {
		t.Fatalf("minified privacy_guard.js must never contain literal </script: %q", string(raw2))
	}

	// Deleting the override file must cleanly fall back to the embedded privacy_guard.js bundle.
	if err := os.Remove(ovr); err != nil {
		t.Fatal(err)
	}
	rawFallback, gzFallback, shaFallback := cache.Get()
	if shaFallback == sha2 || len(gzFallback) == 0 || !bytes.Contains(rawFallback, []byte("__agy_ext_raw")) {
		t.Fatalf("expected deleting override to fall back to embedded privacy_guard.js, got sha=%q (prev=%q) len=%d", shaFallback, sha2, len(rawFallback))
	}
}

func TestMinifyCSSTailwindEmptyCustomPropertyGuard(t *testing.T) {
	// Tailwind v4 empty custom property value `--tw-shadow: ;` must be preserved verbatim.
	twCSS := []byte(`* { --tw-shadow: ; --tw-ring-inset: ; color: rgb(255, 255, 255); }`)
	out := MinifyCSS(twCSS)
	if !bytes.Equal(out, twCSS) {
		t.Fatalf("expected Tailwind CSS with --tw- and ': ;' to bypass minification verbatim, got %q", string(out))
	}

	// Regular CSS without Tailwind empty custom properties is still minified normally.
	plainCSS := []byte(`body { color: #ffffff;   margin: 0px; }`)
	minPlain := MinifyCSS(plainCSS)
	if len(minPlain) >= len(plainCSS) {
		t.Fatalf("expected regular CSS to be minified, got %q", string(minPlain))
	}
}

func TestIconHeadTagsPWAMetadataCompleteness(t *testing.T) {
	tags := IconHeadTags()
	for _, want := range []string{
		`name="theme-color"`,
		`name="mobile-web-app-capable" content="yes"`,
		`name="apple-mobile-web-app-capable" content="yes"`,
		`name="apple-mobile-web-app-title" content="Antigravity"`,
		`name="apple-mobile-web-app-status-bar-style" content="black"`,
		`sizes="276x276"`,
		`rel="manifest"`,
	} {
		if !strings.Contains(tags, want) {
			t.Fatalf("IconHeadTags missing %q in %q", want, tags)
		}
	}
	man, _ := ManifestJSON()
	if !bytes.Contains(man, []byte(`"276x276"`)) {
		t.Fatalf("manifest missing 276x276 logo size: %s", string(man))
	}
}

func TestConservativeHTMLMinifierPreservesSafetyBoundaries(t *testing.T) {
	in := []byte(`<!doctype html><html lang="en"><head><style>* { --tw-ring-inset: ; color: #fff; }</style></head><body><!-- react-boundary --><div class="a b"><p>hello</p></div><span>Hello</span> <span>World</span><pre>  keep   spaces  </pre><script>function keepName(){ var myOriginalVar = 1; while(myOriginalVar < 2){ myOriginalVar++; } return myOriginalVar; }</script></body></html>`)
	out := string(MinifyHTML(in))
	for _, want := range []string{
		`<!doctype html>`,
		`<html lang="en">`,
		`</html>`,
		`<head>`,
		`</head>`,
		`<body>`,
		`</body>`,
		`<!-- react-boundary -->`,
		`class="a b"`,
		`</p>`,
		`<span>Hello</span> <span>World</span>`,
		`<pre>  keep   spaces  </pre>`,
		`--tw-ring-inset: ;`,
		`myOriginalVar`,
		`while(myOriginalVar < 2)`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("MinifyHTML unexpectedly altered/stripped %q:\nout=%s", want, out)
		}
	}
}

func TestPrivacyGuardNodeVMRuntimeRegressions(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping privacy_guard.js VM runtime regressions")
	}
	cache := NewPrivacyGuardCache(
		[]string{"www.gstatic.com", "fonts.gstatic.com", "lh3.googleusercontent.com"},
		[]string{"csp.withgoogle.com", "feedback-pa.googleapis.com", "apis.google.com"},
		"",
	)
	raw, _, _ := cache.Get()

	harness := `
const vm = require('vm');
const assert = require('assert');
const code = process.env.AGY_GUARD_CODE;

class FakeWS {
  constructor(url, protocols) {
    this.url = url;
    this.protocols = protocols;
    this.readyState = 0;
  }
  close() { this.readyState = 3; }
  send() {}
}
FakeWS.CONNECTING = 0; FakeWS.OPEN = 1; FakeWS.CLOSING = 2; FakeWS.CLOSED = 3;
// Brand-check getter on prototype (simulates strict browser WebIDL)
Object.defineProperty(FakeWS.prototype, 'onopen', {
  get() { throw new TypeError('Illegal invocation'); },
  set() { throw new TypeError('Illegal invocation'); },
  configurable: true
});

class FakeRTC {
  constructor(cfg) { this.cfg = cfg; }
  setConfiguration(cfg) { this.cfg = cfg; }
}

const fetchCalls = [];
const openCalls = [];
function rawFetch(input, init) {
  fetchCalls.push({ input, init });
  if (String(input).includes('/__agy_ext_raw/www.gstatic.com/fail502.js')) {
    return Promise.resolve({
      ok: false, status: 502,
      headers: { get: () => 'text/plain' },
      text: async () => 'Bad Gateway'
    });
  }
  return Promise.resolve({
    ok: true, status: 200,
    headers: { get: () => 'application/json' },
    json: async () => ({ ok: true, session_ready: true, csrf_hash: '11223344', hub_state: 'running' })
  });
}

function FakeEl() { this.attrs = {}; }
FakeEl.prototype.setAttribute = function(k, v) { this.attrs[k] = v; };
FakeEl.prototype.setAttributeNS = function(ns, k, v) { this.attrs[k] = v; };
function FakeImg() { FakeEl.call(this); }
FakeImg.prototype = Object.create(FakeEl.prototype);
Object.defineProperty(FakeImg.prototype, 'src', {
  get() { return this._src || ''; },
  set(v) { this._src = v; },
  configurable: true
});
Object.defineProperty(FakeImg.prototype, 'srcset', {
  get() { return this._srcset || ''; },
  set(v) { this._srcset = v; },
  configurable: true
});

const listeners = {};
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval, URL, URLSearchParams, TextEncoder, Uint8Array, Promise, Date, Math, JSON, Object, Array, RegExp, Error, Response, Headers, Request,
  location: { origin: 'https://agy.example.com', protocol: 'https:', host: 'agy.example.com', hostname: 'agy.example.com', pathname: '/', search: '', href: 'https://agy.example.com/', reload: () => {} },
  open: (u) => { openCalls.push(u); return { closed: false }; },
  navigator: { sendBeacon: () => { throw new Error('must not leak cross-origin beacon'); } },
  document: {
    readyState: 'loading',
    addEventListener: (k, fn) => { (listeners[k] = listeners[k] || []).push(fn); },
    createElement: () => new FakeEl(),
    querySelector: () => null,
    querySelectorAll: () => [],
    head: { appendChild: () => {} },
    body: { appendChild: () => {} },
    documentElement: { appendChild: () => {} }
  },
  Element: FakeEl,
  HTMLImageElement: FakeImg,
  WebSocket: FakeWS,
  RTCPeerConnection: FakeRTC,
  fetch: rawFetch,
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  addEventListener: (k, fn) => { (listeners[k] = listeners[k] || []).push(fn); },
  removeEventListener: () => {},
  __AGY_CSRF_HASH__: '11223344',
  __APP_CONFIG__: { csrfToken: 'tok-abc' }
};
sandbox.window = sandbox;
sandbox.self = sandbox;
vm.runInNewContext(code, sandbox);

// 1. Allowlisted URL rewrite + data: URI comma preservation in srcset
const img = new sandbox.HTMLImageElement();
img.src = 'https://www.gstatic.com/images/icon.png';
assert.strictEqual(img.src, '/__agy_ext_raw/www.gstatic.com/images/icon.png');
img.srcset = 'data:image/png;base64,iVBORw0AAAA 1x, https://www.gstatic.com/a.png 2x';
assert(img.srcset.includes('data:image/png;base64,iVBORw0AAAA 1x'));
assert(img.srcset.includes('/__agy_ext_raw/www.gstatic.com/a.png 2x'));

// 2. Cross-origin sendBeacon silently swallowed
assert.strictEqual(sandbox.navigator.sendBeacon('https://csp.withgoogle.com/report', 'x'), true);

// 3. GuardedWS WebIDL brand-check safe & blocks cross-origin WS
const badWS = new sandbox.WebSocket('wss://evil.example.com/ws');
assert.strictEqual(badWS.readyState, 0);
badWS.close();
assert.strictEqual(badWS.readyState, 2);

// 4. GuardedRTC strips public STUN and keeps local ICE
const pc = new sandbox.RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:localhost.evil.com:3478', 'stun:127.0.0.1:3478'] }] });
assert.strictEqual(pc.cfg.iceServers.length, 1);
assert.deepStrictEqual(pc.cfg.iceServers[0].urls, ['stun:127.0.0.1:3478']);

// 5. window.open blocks Google domains (including URL objects, toString objects, and trailing-dot FQDNs) while allowing same-origin navigation
const blockedPopup = sandbox.window.open('https://accounts.google.com/signin', '_blank');
assert.strictEqual(blockedPopup, null);
assert.strictEqual(sandbox.window.open('https://accounts.google.com./signin', '_blank'), null);
assert.strictEqual(sandbox.window.open(new URL('https://accounts.google.com/signin'), '_blank'), null);
assert.strictEqual(sandbox.window.open({ toString: () => 'https://accounts.google.com/signin' }, '_blank'), null);
const allowedPopup = sandbox.window.open('/c/123', '_blank');
assert.ok(allowedPopup && openCalls.length === 1);

// 6. Telemetry RPC silently intercepted, blocked Google fetch returns 204 without TypeError, and /__agy_ext_raw/ 502 does not open offline circuit
sandbox.fetch('/exa.seat_management_pb.SeatManagementService/RecordError', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).then(async (resp) => {
  assert.strictEqual(resp.status, 200);
  assert.strictEqual(fetchCalls.length, 0);
  const blkResp = await sandbox.fetch('https://accounts.google.com/signin');
  assert.strictEqual(blkResp.status, 204);
  const blkDotResp = await sandbox.fetch('https://accounts.google.com./signin');
  assert.strictEqual(blkDotResp.status, 204);
  assert.strictEqual(fetchCalls.length, 0);
  const extResp = await sandbox.fetch('https://www.gstatic.com/fail502.js');
  assert.strictEqual(extResp.status, 502);
  // Subsequent same-origin API call must NOT be short-circuited by offline downMode
  const apiResp = await sandbox.fetch('/api/ping');
  assert.strictEqual(apiResp.status, 200);
  process.exit(0);
}).catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(nodeBin, "-e", harness)
	cmd.Env = append(os.Environ(), "AGY_GUARD_CODE="+string(raw))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("privacy_guard.js Node VM runtime regression failed: %v\noutput:\n%s", err, string(out))
	}
}
