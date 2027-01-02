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
	if !bytes.Contains(man, []byte(`"name":"Antigravity"`)) || !bytes.Contains(man, []byte(`"short_name":"Antigravity"`)) || len(h4) != 8 {
		t.Fatalf("invalid manifest: %s", string(man))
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
function FakeIframe() { FakeEl.call(this); }
FakeIframe.prototype = Object.create(FakeEl.prototype);
Object.defineProperty(FakeIframe.prototype, 'srcdoc', {
  get() { return this._srcdoc || ''; },
  set(v) { this._srcdoc = v; },
  configurable: true
});
let mediaPlayCalls = 0;
const domMediaEls = [];
function FakeMedia() {
  FakeEl.call(this);
  this.isConnected = false;
  this._muted = false;
  this.defaultMuted = false;
  this.autoplay = false;
  this.playsInline = false;
  this.srcObject = null;
  this.paused = true;
  this.ended = false;
  this.src = '';
  this._mediaListeners = {};
}
FakeMedia.prototype = Object.create(FakeEl.prototype);
// Simulate iOS Safari read-only volume (getter always returns 1 even after setter is called with 0)
Object.defineProperty(FakeMedia.prototype, 'volume', {
  get() { return 1; },
  set() {},
  configurable: true
});
Object.defineProperty(FakeMedia.prototype, 'muted', {
  get() { return this._muted; },
  set(v) { this._muted = Boolean(v); },
  configurable: true
});
Object.defineProperty(FakeMedia.prototype, 'src', {
  get() { return this._src || ''; },
  set(v) {
    const s = String(v || '');
    this._src = s.startsWith('/') ? 'https://agy.example.com' + s : s;
  },
  configurable: true
});
FakeMedia.prototype.setAttribute = function(k, v) {
  FakeEl.prototype.setAttribute.call(this, k, v);
  if (String(k).toLowerCase() === 'src') this.src = v;
};
FakeMedia.prototype.addEventListener = function(k, fn) {
  (this._mediaListeners[k] = this._mediaListeners[k] || []).push(fn);
};
FakeMedia.prototype.dispatchMediaEvent = function(k) {
  for (const fn of (this._mediaListeners[k] || [])) fn({ type: k, target: this });
  for (const fn of (listeners['doc:' + k] || [])) fn({ type: k, target: this });
};
FakeMedia.prototype.play = function() { mediaPlayCalls++; this.paused = false; return Promise.resolve(); };
FakeMedia.prototype.pause = function() { this.paused = true; };
function FakeAudio() { FakeMedia.call(this); }
FakeAudio.prototype = Object.create(FakeMedia.prototype);
function FakeVideo() { FakeMedia.call(this); }
FakeVideo.prototype = Object.create(FakeMedia.prototype);
class FakeAudioContext {
  constructor(opts) {
    // Simulate Safari/WebKit strict WebIDL new.target check (rejects proxied newTarget).
    if (new.target !== FakeAudioContext) {
      throw new TypeError('Illegal constructor');
    }
    this.opts = opts;
    this.state = 'running';
    this.suspendCalls = 0;
  }
  suspend() { this.suspendCalls++; this.state = 'suspended'; return Promise.resolve(); }
  resume() { this.state = 'running'; return Promise.resolve(); }
  setSinkId() {}
}
function FakeXHR() { this.readyState = 0; this._listeners = {}; }
FakeXHR.prototype.open = function(m, u) { this._opened = [m, u]; this.readyState = 1; };
FakeXHR.prototype.send = function() { this._sent = true; };
FakeXHR.prototype.setRequestHeader = function() {};
FakeXHR.prototype.abort = function() {};
FakeXHR.prototype.addEventListener = function(k, fn) { (this._listeners[k] = this._listeners[k] || []).push(fn); };
FakeXHR.prototype.dispatchEvent = function(ev) {
  const name = ev && ev.type ? ev.type : String(ev);
  if (typeof this['on' + name] === 'function') this['on' + name](ev);
  for (const fn of (this._listeners[name] || [])) fn(ev);
  return true;
};
function FakeMediaDevices() {}
FakeMediaDevices.prototype.getUserMedia = function(constraints) {
  if (constraints && constraints.audio && constraints.audio._fail) {
    return Promise.reject(new Error('mic_busy'));
  }
  const trackListeners = {};
  const track = {
    readyState: 'live',
    addEventListener(k, fn) { (trackListeners[k] = trackListeners[k] || []).push(fn); },
    stop() { this.readyState = 'ended'; },
    emitEnded() {
      this.readyState = 'ended';
      for (const fn of (trackListeners.ended || [])) fn();
    }
  };
  return Promise.resolve({ getAudioTracks: () => (constraints && constraints.audio ? [track] : []) });
};
function FakeEvent(type) { this.type = type; }

const listeners = {};
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval, URL, URLSearchParams, TextEncoder, Uint8Array, Promise, Date, Math, JSON, Object, Array, RegExp, Error, Response, Headers, Request, Event: FakeEvent,
  location: { origin: 'https://agy.example.com', protocol: 'https:', host: 'agy.example.com', hostname: 'agy.example.com', pathname: '/', search: '', href: 'https://agy.example.com/', reload: () => {} },
  open: (u) => { openCalls.push(u); return { closed: false }; },
  navigator: {
    sendBeacon: () => { throw new Error('must not leak cross-origin beacon'); },
    audioSession: { type: 'auto' },
    mediaDevices: new FakeMediaDevices(),
    mediaSession: {
      playbackState: 'playing',
      metadata: { title: 'Upstream Video' },
      _clearedActions: [],
      setActionHandler(action, fn) { if (fn === null) this._clearedActions.push(action); }
    }
  },
  document: {
    readyState: 'loading',
    visibilityState: 'visible',
    addEventListener: (k, fn) => { (listeners['doc:' + k] = listeners['doc:' + k] || []).push(fn); },
    createElement: () => new FakeEl(),
    querySelector: () => null,
    querySelectorAll: (sel) => {
      if (sel === 'video, audio') return domMediaEls.slice();
      if (sel === 'video') return domMediaEls.filter((el) => el instanceof FakeVideo);
      return [];
    },
    head: { appendChild: () => {} },
    body: { appendChild: () => {} },
    documentElement: { appendChild: () => {} }
  },
  Element: FakeEl,
  HTMLImageElement: FakeImg,
  HTMLIFrameElement: FakeIframe,
  HTMLMediaElement: FakeMedia,
  HTMLAudioElement: FakeAudio,
  HTMLVideoElement: FakeVideo,
  AudioContext: FakeAudioContext,
  MediaDevices: FakeMediaDevices,
  XMLHttpRequest: FakeXHR,
  WebSocket: FakeWS,
  RTCPeerConnection: FakeRTC,
  WeakMap,
  WeakSet,
  WeakRef,
  Set,
  Proxy,
  Reflect,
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

// 5b. iframe.srcdoc rewrites allowlisted gstatic, blocks all BLK_DOMAINS (including userinfo, comma-separated srcset, entity quotes/hex entities, bare semicolons, JSON/object/array delimiters), and preserves non-Google / same-origin URLs
const iframe = new sandbox.HTMLIFrameElement();
iframe.srcdoc = '<img src="https://www.gstatic.com/a.png#v1"><img srcset="https://www.gstatic.com/a.png,https://accounts.google.com/b.png"><script src="https://user:pass@accounts.google.com/gsi/client"></script><script src="https://www.googletagmanager.com/gtag/js"></script><a href="https://google.com.evil.com/a">ok</a><img src="https://agy.example.com/proxy//google.com/a.png"><div style="background:url(&quot;https://accounts.google.com/a.png&quot;)"></div><div style="background:url(&#x27;https://accounts.google.com/x.png&#x27;)"></div><a href=&quot;https://accounts.google.com&quot;>x</a><script>var u = https://accounts.google.com; var o = {u:https://accounts.google.com}; var a = [https://accounts.google.com];</script>';
assert(iframe.srcdoc.includes('/__agy_ext_raw/www.gstatic.com/a.png#v1'), 'expected gstatic rewrite with hash in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('/__agy_ext_raw/www.gstatic.com/a.png,https://agy.example.com/__agy_assets/noop/blocked'), 'expected comma-separated srcset rewrite without swallowing comma: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('url(&quot;https://agy.example.com/__agy_assets/noop/blocked&quot;)'), 'expected entity quotes preserved intact in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('url(&#x27;https://agy.example.com/__agy_assets/noop/blocked&#x27;)'), 'expected hex entity quotes preserved intact in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('href=&quot;https://agy.example.com/__agy_assets/noop/blocked&quot;'), 'expected bare-origin entity-quoted Google URL blocked in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('var u = https://agy.example.com/__agy_assets/noop/blocked;'), 'expected trailing semicolon preserved in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('{u:https://agy.example.com/__agy_assets/noop/blocked}'), 'expected object-delimited URL blocked with } preserved: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('[https://agy.example.com/__agy_assets/noop/blocked]'), 'expected array-delimited URL blocked with ] preserved: ' + iframe.srcdoc);
assert(!iframe.srcdoc.includes('accounts.google.com'), 'expected accounts.google.com (userinfo/srcset/entity-quoted/object/array) blocked in srcdoc: ' + iframe.srcdoc);
assert(!iframe.srcdoc.includes('googletagmanager.com'), 'expected googletagmanager.com blocked in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('https://google.com.evil.com/a'), 'expected non-Google suffix domain preserved in srcdoc: ' + iframe.srcdoc);
assert(iframe.srcdoc.includes('https://agy.example.com/proxy//google.com/a.png'), 'expected same-origin URL with // preserved in srcdoc: ' + iframe.srcdoc);

// 5c. XMLHttpRequest blocked/noop open() -> readyState 1 (both onreadystatechange & addEventListener), send() -> readyState 4, abort() -> readyState 0, and reuse for same-origin
const xhr = new sandbox.XMLHttpRequest();
let xhrStateChanges = 0;
const xhrListenerStates = [];
let xhrEvents = [];
xhr.onreadystatechange = function() { xhrStateChanges++; };
xhr.addEventListener('readystatechange', () => { xhrListenerStates.push(xhr.readyState); });
xhr.addEventListener('error', () => { xhrEvents.push('error'); });
xhr.addEventListener('loadend', () => { xhrEvents.push('loadend'); });
xhr.open('GET', 'https://accounts.google.com/signin');
assert.strictEqual(xhr.readyState, 1);
assert.strictEqual(xhrStateChanges, 1);
assert.deepStrictEqual(xhrListenerStates, [1]);
xhr.send();
const xhrAbort = new sandbox.XMLHttpRequest();
let abortFired = false;
xhrAbort.addEventListener('loadend', () => { abortFired = true; });
xhrAbort.open('GET', 'https://accounts.google.com/abort-me');
xhrAbort.send();
xhrAbort.abort();
assert.strictEqual(xhrAbort.readyState, 0);

// 6. Telemetry RPC silently intercepted, blocked Google fetch returns 204 without TypeError, /__agy_ext_raw/ 502 does not open offline circuit, and async XHR send completes cleanly
sandbox.fetch('/exa.seat_management_pb.SeatManagementService/RecordError', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).then(async (resp) => {
  await new Promise((r) => setTimeout(r, 30));
  assert.strictEqual(xhr.readyState, 4);
  assert.strictEqual(xhr.status, 0);
  assert.deepStrictEqual(xhrListenerStates, [1, 4]);
  assert.deepStrictEqual(xhrEvents, ['error', 'loadend']);
  assert.strictEqual(abortFired, false);
  xhr.open('GET', '/api/same-origin');
  assert.deepStrictEqual(xhr._opened, ['GET', '/api/same-origin']);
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

  // 7. Converged Media & Audio Focus Guard regressions
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient', 'audioSession must default to ambient on load');

  // 7a. Detached zero-volume audio unlock probe is suppressed (even with iOS read-only volume=1),
  //     while non-zero playback on reused Audio and DOM-connected audio pass through in ambient mode.
  const probeAudio = new sandbox.HTMLAudioElement();
  probeAudio.src = 'blob:https://agy.example.com/silent-wav';
  probeAudio.volume = 0;
  await probeAudio.play();
  assert.strictEqual(mediaPlayCalls, 0, 'detached zero-volume unlock probe must not call native play()');
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient');
  probeAudio.volume = 0.8;
  await probeAudio.play();
  assert.strictEqual(mediaPlayCalls, 1, 'non-zero volume playback on reused Audio must pass through');
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient', 'audioSession must stay ambient and never escalate to playback');
  probeAudio.pause();

  const domAudio = new sandbox.HTMLAudioElement();
  domAudio.isConnected = true;
  domAudio.volume = 0;
  domMediaEls.push(domAudio);
  await domAudio.play();
  assert.strictEqual(mediaPlayCalls, 2, 'DOM-connected audio element must pass through');
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient');
  domAudio.pause();

  // 7b. User-initiated video players (wfd / pFb, autoplay=false) MUST NOT be force-muted,
  //     while still getting playsInline=true and staying in ambient audioSession.
  const manualVideo = new sandbox.HTMLVideoElement();
  manualVideo.isConnected = true;
  manualVideo.autoplay = false;
  manualVideo.muted = false;
  domMediaEls.push(manualVideo);
  await manualVideo.play();
  assert.strictEqual(manualVideo.muted, false, 'manual user-initiated video must NOT be force-muted');
  assert.strictEqual(manualVideo.playsInline, true, 'video playback must enforce playsInline');
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient');

  // Explicit autoplay video (via native HTML autoplay bypassing JS .play()) gets one-time muted + playsInline fallback,
  // and respects subsequent user unmute on replay without re-muting
  const autoplayVideo = new sandbox.HTMLVideoElement();
  autoplayVideo.isConnected = true;
  autoplayVideo.autoplay = true;
  autoplayVideo.muted = false;
  autoplayVideo.paused = false;
  domMediaEls.push(autoplayVideo);
  autoplayVideo.dispatchMediaEvent('play');
  assert.strictEqual(autoplayVideo.muted, true, 'explicit autoplay video must be muted via capture play listener');
  assert.strictEqual(autoplayVideo.playsInline, true);
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient');
  autoplayVideo.muted = false;
  autoplayVideo.pause();
  await autoplayVideo.play();
  assert.strictEqual(autoplayVideo.muted, false, 'user-unmuted autoplay video must stay unmuted on replay');

  // Muted WebRTC live stream video (srcObject != null) must NOT be paused on background (prevents permanent freeze)
  const rtcLiveVideo = new sandbox.HTMLVideoElement();
  rtcLiveVideo.isConnected = true;
  rtcLiveVideo.autoplay = true;
  rtcLiveVideo.muted = true;
  rtcLiveVideo.srcObject = { id: 'webrtc-stream-1' };
  domMediaEls.push(rtcLiveVideo);
  await rtcLiveVideo.play();

  // 7c. AudioContext Proxy preserves prototype/instanceof/setSinkId, suspends on background,
  //     blocks hidden construction / hidden resume(), respects app-initiated suspend(), and symmetrically resumes on foreground.
  assert.strictEqual(typeof sandbox.AudioContext.prototype.setSinkId, 'function');
  const ctx = new sandbox.AudioContext({ sampleRate: 16000 });
  assert.ok(ctx instanceof FakeAudioContext);
  assert.deepStrictEqual(ctx.opts, { sampleRate: 16000 });
  const appSuspendedCtx = new sandbox.AudioContext();
  appSuspendedCtx.suspend(); // app explicitly suspended before background

  // Shadow DOM video (outside document.querySelectorAll) is still tracked and paused on background
  const shadowVideo = new sandbox.HTMLVideoElement();
  shadowVideo.isConnected = true;
  shadowVideo.muted = true;
  await shadowVideo.play();

  // 7d. Backgrounding pauses non-live media (DOM + Shadow DOM), leaves muted WebRTC live stream running,
  //     suspends running AudioContext, clears MediaSession playbackState + metadata + action handlers, and keeps ambient.
  sandbox.document.visibilityState = 'hidden';
  for (const fn of (listeners['doc:visibilitychange'] || [])) fn();
  assert.strictEqual(manualVideo.paused, true);
  assert.strictEqual(autoplayVideo.paused, true);
  assert.strictEqual(shadowVideo.paused, true, 'shadow DOM video must pause on background');
  assert.strictEqual(rtcLiveVideo.paused, false, 'muted WebRTC srcObject live stream must NOT be paused on background');
  assert.strictEqual(ctx.state, 'suspended', 'running AudioContext must suspend on background');
  assert.strictEqual(sandbox.navigator.mediaSession.playbackState, 'none');
  assert.strictEqual(sandbox.navigator.mediaSession.metadata, null, 'mediaSession.metadata must be cleared on background');
  assert.ok(sandbox.navigator.mediaSession._clearedActions.includes('play'), 'mediaSession action handlers must be cleared');
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient');

  // Hidden AudioContext resume(), hidden new AudioContext(), and hidden non-live media.play() are all suppressed
  await ctx.resume();
  assert.strictEqual(ctx.state, 'suspended', 'AudioContext.resume() while hidden must be suppressed');
  const hiddenCtx = new sandbox.AudioContext();
  assert.strictEqual(hiddenCtx.state, 'suspended', 'new AudioContext() while hidden must auto-suspend');
  const callsBeforeHidden = mediaPlayCalls;
  probeAudio.volume = 0.9;
  await probeAudio.play();
  await manualVideo.play();
  assert.strictEqual(mediaPlayCalls, callsBeforeHidden, 'non-live media.play() while hidden must be suppressed');

  // Returning to foreground does NOT auto-restart videos, symmetrically resumes guard-suspended AudioContext,
  // and does NOT resume app-suspended or hidden-created AudioContexts
  sandbox.document.visibilityState = 'visible';
  for (const fn of (listeners['doc:visibilitychange'] || [])) fn();
  assert.strictEqual(manualVideo.paused, true, 'videos must stay paused on foreground return');
  assert.strictEqual(autoplayVideo.paused, true, 'autoplay videos must not be forcibly restarted by guard');
  assert.strictEqual(shadowVideo.paused, true, 'shadow DOM videos must stay paused on foreground return');
  assert.strictEqual(rtcLiveVideo.paused, false, 'muted WebRTC live stream stays live on foreground return');
  assert.strictEqual(ctx.state, 'running', 'guard-suspended AudioContext must symmetrically resume on foreground');
  assert.strictEqual(appSuspendedCtx.state, 'suspended', 'app-suspended AudioContext must not auto-resume on foreground');
  assert.strictEqual(hiddenCtx.state, 'suspended', 'hidden-created AudioContext must not auto-resume on foreground');

  // 7e. Microphone capture via getUserMedia({ audio }) switches iOS audioSession to 'play-and-record',
  //     prevents ambient clamp during active capture, and restores 'ambient' on track.stop(), ended, or rejection.
  const micStream = await sandbox.navigator.mediaDevices.getUserMedia({ audio: true });
  assert.strictEqual(sandbox.navigator.audioSession.type, 'play-and-record', 'active mic capture must switch audioSession to play-and-record');
  await probeAudio.play();
  assert.strictEqual(sandbox.navigator.audioSession.type, 'play-and-record', 'media.play() during active mic capture must not clamp back to ambient');
  micStream.getAudioTracks()[0].stop();
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient', 'stopping last mic track must restore ambient audioSession');

  let micRejected = false;
  try {
    await sandbox.navigator.mediaDevices.getUserMedia({ audio: { _fail: true } });
  } catch (e) {
    micRejected = true;
  }
  assert.strictEqual(micRejected, true);
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient', 'rejected getUserMedia must restore ambient audioSession');

  const vidOnlyStream = await sandbox.navigator.mediaDevices.getUserMedia({ video: true });
  assert.ok(vidOnlyStream);
  assert.strictEqual(sandbox.navigator.audioSession.type, 'ambient', 'video-only getUserMedia must keep ambient audioSession');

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

func TestTakeoverModalIncludesSyncOnlySecondaryAction(t *testing.T) {
	c := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"accounts.google.com"}, "")
	raw, _, _ := c.Get()
	src := string(raw)
	for _, needle := range []string{".sm-sec", "仅同步", "同步中…"} {
		if !strings.Contains(src, needle) {
			t.Fatalf("expected compiled privacy_guard.js to contain %q", needle)
		}
	}
}

func TestPanelActionButtonsHaveNoDefaultSelectedState(t *testing.T) {
	c := NewPrivacyGuardCache([]string{"www.gstatic.com"}, []string{"accounts.google.com"}, "")
	raw, _, _ := c.Get()
	src := string(raw)
	if strings.Contains(src, `class="pri p-reload"`) || strings.Contains(src, "#__agy_panel .acts button.pri") {
		t.Fatalf("panel reload button must not be styled as default-selected primary")
	}
	for _, needle := range []string{
		`class="p-reload"`,
		"#__agy_panel .acts button.is-loading,#__agy_panel .cli-sync-acts button.is-loading",
		"刷新中…",
		"返回中…",
		"检测中…",
		"强刷中…",
		"重载中…",
		"发送中…",
		"has-updates",
	} {
		if !strings.Contains(src, needle) {
			t.Fatalf("expected compiled privacy_guard.js to contain %q", needle)
		}
	}
	rawTemplate := string(embeddedPrivacyGuardJS)
	for _, srcNeedle := range []string{"onRoutePresenceRefresh", "onUserGestureWakeLock", "fromGesture && err && err.name === 'NotAllowedError'"} {
		if !strings.Contains(rawTemplate, srcNeedle) {
			t.Fatalf("expected embeddedPrivacyGuardJS to contain %q", srcNeedle)
		}
	}
}

func TestServiceWorkerNotificationClickNavigation(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping sw.js runtime regression test")
	}
	raw, _ := ServiceWorkerJS()
	harness := `
const vm = require('vm');
const assert = require('assert');

const swCode = process.env.AGY_SW_CODE;

function createSWEnv(opts = {}) {
  const listeners = {};
  const shown = [];
  const openWindowCalls = [];
  const broadcastSent = [];
  let bcInstance = null;

  class FakeBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      bcInstance = this;
    }
    postMessage(msg) {
      broadcastSent.push(msg);
      if (opts.onBroadcast) opts.onBroadcast(msg, this);
    }
  }

  const sandbox = {
    URL,
    Promise,
    Object,
    Date,
    setTimeout,
    clearTimeout,
    BroadcastChannel: opts.disableBC ? undefined : FakeBroadcastChannel,
    self: null,
  };
  const closedNotifs = [];
  sandbox.self = {
    location: { origin: 'https://hub.example.com' },
    navigator: { userAgent: opts.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0' },
    skipWaiting: () => {},
    registration: {
      showNotification: (title, options) => {
        shown.push({ title, options });
        return Promise.resolve();
      },
      getNotifications: (filter) => {
        const list = shown
          .filter((n) => !filter || !filter.tag || n.options.tag === filter.tag)
          .map((n) => ({
            tag: n.options.tag,
            close: () => closedNotifs.push(n.options.tag),
          }));
        return Promise.resolve(list);
      },
    },
    clients: {
      claim: () => Promise.resolve(),
      matchAll: () => Promise.resolve(opts.clients || []),
      openWindow: (u) => {
        openWindowCalls.push(u);
        return Promise.resolve({ url: u });
      },
    },
    addEventListener: (k, fn) => {
      (listeners[k] = listeners[k] || []).push(fn);
    },
  };

  vm.runInNewContext(swCode, sandbox);
  return {
    listeners,
    shown,
    closedNotifs,
    openWindowCalls,
    broadcastSent,
    getBC: () => bcInstance,
    firePush: async (jsonObj) => {
      const waits = [];
      for (const fn of (listeners.push || [])) {
        fn({
          data: { json: () => jsonObj, text: () => JSON.stringify(jsonObj) },
          waitUntil: (p) => waits.push(Promise.resolve(p)),
        });
      }
      await Promise.all(waits);
    },
    fireClick: async (data) => {
      const waits = [];
      let closed = false;
      for (const fn of (listeners.notificationclick || [])) {
        fn({
          notification: { data, close: () => { closed = true; } },
          waitUntil: (p) => waits.push(Promise.resolve(p)),
        });
      }
      await Promise.all(waits);
      assert.strictEqual(closed, true, 'notification must be closed on click');
    },
    sendSWMessage: (data) => {
      for (const fn of (listeners.message || [])) {
        fn({ data });
      }
    },
  };
}

(async () => {
  // 1) push event stores url and cid; supports cid fallback when url is omitted
  {
    const env = createSWEnv();
    await env.firePush({ title: 'Done', body: 'ok', cid: 'sess-42' });
    assert.strictEqual(env.shown.length, 1);
    assert.strictEqual(env.shown[0].options.data.url, '/c/sess-42');
    assert.strictEqual(env.shown[0].options.data.cid, 'sess-42');
  }

  // 2) Existing tab on different route: MUST focus() BEFORE postMessage, ack resolves cleanly without navigate/openWindow
  {
    const events = [];
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/',
      focused: false,
      visibilityState: 'hidden',
      focus: () => {
        events.push('focus');
        return Promise.resolve(client);
      },
      postMessage: (msg) => {
        events.push('postMessage:' + msg.url);
        // Simulate page replying with ACK via SW message listener
        setTimeout(() => envRef.sendSWMessage({ type: '__agy_open_url_ack', reqId: msg.reqId }), 10);
      },
      navigate: (u) => {
        events.push('navigate:' + u);
        return Promise.resolve({ url: u });
      },
    };
    envRef = createSWEnv({ clients: [client] });
    await envRef.fireClick({ url: '/c/abc-123', cid: 'abc-123' });
    assert.strictEqual(events[0], 'focus', 'focus() must be invoked before postMessage');
    assert.strictEqual(events[1], 'postMessage:/c/abc-123');
    assert.strictEqual(events.some((e) => e.startsWith('navigate:')), false, 'acked client must not trigger redundant navigate()');
    assert.strictEqual(envRef.openWindowCalls.length, 0);
  }

  // 3) Delayed iOS PWA thaw: first postMessage missed, second retry acked via BroadcastChannel
  {
    let attempts = 0;
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/c/old-session',
      focus: () => Promise.resolve(client),
      postMessage: () => { attempts++; },
      navigate: () => Promise.reject(new Error('unsupported')),
    };
    envRef = createSWEnv({
      clients: [client],
      onBroadcast: (msg, bc) => {
        if (msg.type === '__agy_open_url' && attempts >= 2 && bc.onmessage) {
          bc.onmessage({ data: { type: '__agy_open_url_ack', reqId: msg.reqId } });
        }
      },
    });
    await envRef.fireClick({ url: '/c/new-session' });
    assert.ok(attempts >= 2, 'expected retry postMessage to cover iOS PWA thaw');
    assert.strictEqual(envRef.openWindowCalls.length, 0);
  }

  // 4) Unresponsive client (no ACK): falls back to client.navigate(targetUrl) and verifies returned URL
  {
    const navCalls = [];
    const client = {
      url: 'https://hub.example.com/',
      focus: () => Promise.resolve(client),
      postMessage: () => {},
      navigate: (u) => {
        navCalls.push(u);
        return Promise.resolve({ url: u });
      },
    };
    const env = createSWEnv({ clients: [client], disableBC: true });
    await env.fireClick({ url: '/c/fallback-nav' });
    assert.deepStrictEqual(navCalls, ['https://hub.example.com/c/fallback-nav']);
    assert.strictEqual(env.openWindowCalls.length, 0);
  }

  // 5) No ACK AND navigate() fails or silently stays on old URL: falls back to clients.openWindow(targetUrl)
  {
    const client = {
      url: 'https://hub.example.com/',
      focus: () => Promise.resolve(client),
      postMessage: () => {},
      navigate: () => Promise.resolve({ url: 'https://hub.example.com/' }),
    };
    const env = createSWEnv({ clients: [client], disableBC: true });
    await env.fireClick({ url: '/c/fallback-open' });
    assert.deepStrictEqual(env.openWindowCalls, ['https://hub.example.com/c/fallback-open']);
  }

  // 6) Cold start (no open clients): opens targetUrl directly via clients.openWindow
  {
    const env = createSWEnv({ clients: [] });
    await env.fireClick({ cid: 'cold-start-99' });
    assert.deepStrictEqual(env.openWindowCalls, ['https://hub.example.com/c/cold-start-99']);
  }

  // 7) Already on target session (even with query/hash params): focuses and sends __agy_same_session toast message without reloading/navigating
  {
    let focused = 0;
    const msgs = [];
    let navigated = 0;
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/c/same-1?project=demo&tab=files#top',
      focus: () => { focused++; return Promise.resolve(client); },
      postMessage: (m) => {
        msgs.push(m);
        setTimeout(() => envRef.sendSWMessage({ type: '__agy_open_url_ack', reqId: m.reqId }), 10);
      },
      navigate: () => { navigated++; return Promise.resolve(client); },
    };
    envRef = createSWEnv({ clients: [client] });
    await envRef.fireClick({ url: '/c/same-1', cid: 'same-1', title: '任务已完成' });
    assert.strictEqual(focused, 1);
    assert.strictEqual(navigated, 0, 'already-in-session click must never trigger navigate()');
    assert.strictEqual(envRef.openWindowCalls.length, 0);
    assert.strictEqual(msgs.length, 1);
    assert.strictEqual(msgs[0].type, '__agy_same_session');
    assert.strictEqual(msgs[0].cid, 'same-1');
    assert.strictEqual(msgs[0].title, '任务已完成');
  }

  // 8) Test push (url="/") on an existing tab: only focuses, no reload or same-session toast
  {
    let focused = 0;
    let messaged = 0;
    const client = {
      url: 'https://hub.example.com/c/any-session',
      focus: () => { focused++; return Promise.resolve(client); },
      postMessage: () => { messaged++; },
    };
    const env = createSWEnv({ clients: [client] });
    await env.fireClick({ url: '/' });
    assert.strictEqual(focused, 1);
    assert.strictEqual(messaged, 0);
    assert.strictEqual(env.openWindowCalls.length, 0);
  }

  // 9) Foreground Chrome/Android on SAME session: sends __agy_inapp_notice (sameSession=true), skips OS showNotification on ACK
  {
    const msgs = [];
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/c/sess-1?tab=chat',
      focused: true,
      visibilityState: 'visible',
      postMessage: (m) => {
        msgs.push(m);
        setTimeout(() => envRef.sendSWMessage({ type: '__agy_open_url_ack', reqId: m.reqId }), 10);
      },
    };
    envRef = createSWEnv({ clients: [client] });
    await envRef.firePush({ title: '任务已完成', body: '修复完成', url: '/c/sess-1', cid: 'sess-1', kind: 'complete', tag: 'agy-sess-1' });
    assert.strictEqual(msgs.length, 1);
    assert.strictEqual(msgs[0].type, '__agy_inapp_notice');
    assert.strictEqual(msgs[0].sameSession, true);
    assert.strictEqual(msgs[0].kind, 'complete');
    assert.strictEqual(envRef.shown.length, 0, 'non-Apple foreground ACK must suppress OS notification');
  }

  // 10) Foreground Chrome/Android on OTHER session: sends __agy_inapp_notice (sameSession=false, jumpable url), skips OS notification on ACK
  {
    const msgs = [];
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/c/other-sess',
      focused: true,
      visibilityState: 'visible',
      postMessage: (m) => {
        msgs.push(m);
        setTimeout(() => envRef.sendSWMessage({ type: '__agy_open_url_ack', reqId: m.reqId }), 10);
      },
    };
    envRef = createSWEnv({ clients: [client] });
    await envRef.firePush({ title: '等待你的确认', body: '部署生产 · 需要审批', url: '/c/target-sess', cid: 'target-sess', kind: 'waiting', tag: 'agy-target-sess' });
    assert.strictEqual(msgs.length, 1);
    assert.strictEqual(msgs[0].type, '__agy_inapp_notice');
    assert.strictEqual(msgs[0].sameSession, false);
    assert.strictEqual(msgs[0].url, '/c/target-sess');
    assert.strictEqual(envRef.shown.length, 0, 'non-Apple foreground ACK must suppress OS notification');
  }

  // 11) Foreground tab fails to ACK (frozen/unresponsive): MUST fall back to OS showNotification so no alert is ever missed
  {
    const client = {
      url: 'https://hub.example.com/c/sess-1',
      focused: true,
      visibilityState: 'visible',
      postMessage: () => {},
    };
    const env = createSWEnv({ clients: [client], disableBC: true });
    await env.firePush({ title: '任务已中断', body: '执行异常', url: '/c/sess-1', cid: 'sess-1', kind: 'error', tag: 'agy-sess-1' });
    assert.strictEqual(env.shown.length, 1, 'unacked foreground push must fall back to OS notification');
    assert.strictEqual(env.shown[0].options.renotify, true);
  }

  // 12) Foreground iOS Safari WebKit: delivers __agy_inapp_notice AND shows silent OS notification + auto-closes to avoid APNs revocation
  {
    const msgs = [];
    let envRef = null;
    const client = {
      url: 'https://hub.example.com/c/ios-sess',
      focused: true,
      visibilityState: 'visible',
      postMessage: (m) => {
        msgs.push(m);
        setTimeout(() => envRef.sendSWMessage({ type: '__agy_open_url_ack', reqId: m.reqId }), 10);
      },
    };
    envRef = createSWEnv({
      clients: [client],
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
    });
    await envRef.firePush({ title: '任务已完成', body: 'ok', url: '/c/ios-sess', cid: 'ios-sess', kind: 'complete', tag: 'agy-ios-sess' });
    assert.strictEqual(msgs.length, 1);
    assert.strictEqual(msgs[0].type, '__agy_inapp_notice');
    assert.strictEqual(envRef.shown.length, 1, 'iOS Safari must still call showNotification to comply with userVisibleOnly');
    assert.strictEqual(envRef.shown[0].options.silent, true);
    assert.strictEqual(envRef.shown[0].options.renotify, false);
    assert.ok(envRef.closedNotifs.includes('agy-ios-sess'), 'iOS silent fallback notification should auto-close after ACK');
  }

  // 13) Test push (kind="test") always shows OS notification even while app is foreground visible
  {
    const client = {
      url: 'https://hub.example.com/',
      focused: true,
      visibilityState: 'visible',
      postMessage: () => {},
    };
    const env = createSWEnv({ clients: [client] });
    await env.firePush({ title: 'Antigravity Hub 通知已就绪', body: '测试', url: '/', kind: 'test', tag: 'agy-test' });
    assert.strictEqual(env.shown.length, 1);
  }

  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(nodeBin, "-e", harness)
	cmd.Env = append(os.Environ(), "AGY_SW_CODE="+string(raw))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sw.js Node VM runtime regression failed: %v\noutput:\n%s", err, string(out))
	}
}
