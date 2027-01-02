/**
 * Antigravity Hub frontend guard script: zero-Google direct connection defense,
 * cross-device fault tolerance & sync controls, and project path / Git branch pill.
 *
 * Loaded and compiled by internal/assets.PrivacyGuardCache with placeholder substitution:
 *   - __AGY_ALLOWED_HOSTS__  : JSON array of allowlisted static asset hosts proxied via /__agy_ext_raw/
 *   - __AGY_BLOCKED_HOSTS__  : JSON array of Google telemetry/feedback hosts silently blocked in browser
 */
(function () {
  var H = __AGY_ALLOWED_HOSTS__;
  var B = __AGY_BLOCKED_HOSTS__;

  // =========================================================================
  // 1. Zero-Google direct connection defense (URL rewrite, DOM/property hooks, sendBeacon/WS/WebRTC guard)
  // =========================================================================

  function rw(v, kind) {
    if (typeof v !== 'string') return v;
    var s = v.trim();
    if (!s) return v;
    if (s.indexOf('//') === 0) s = location.protocol + s;
    if (!/^https?:\/\//i.test(s)) return v;
    try {
      var u = new URL(s);
      var h = u.hostname.toLowerCase().replace(/\.+$/, '');
      if (h === 'fonts.googleapis.com') return '/__agy_assets/empty.css';
      if (H.indexOf(h) !== -1) return '/__agy_ext_raw/' + h + u.pathname + u.search;
      if (isNoopUrl(s) || isBlk(s)) {
        if (kind === 'script') return '/__agy_assets/noop.js';
        if (kind === 'link') return '/__agy_assets/empty.css';
        if (kind === 'iframe') return '/__agy_assets/noop.html';
        return '/__agy_assets/noop/blocked';
      }
    } catch (e) {}
    return v;
  }

  function rwDoc(s) {
    if (typeof s !== 'string' || (s.indexOf('://') === -1 && s.indexOf('//') === -1)) return s;
    var o = location.origin;
    // Match full URL tokens at HTML/CSS/JS delimiters without splitting HTML entities (e.g. &quot;, &#x27;, &amp;),
    // then strip trailing entity quotes or bare semicolons back into `trail` before URL parsing.
    return s.replace(/(^|[\s"'=(,;`:[\]{])((?:https?:)?\/\/[^\s"'<>),`\]}]+)/gi, function (full, pre, rawUrl) {
      var trail = '';
      for (;;) {
        var entMatch = rawUrl.match(/((?:&quot;|&apos;|&#0*39;|&#0*34;|&#x0*27;|&#x0*22;|&lt;|&gt;)+)$/i);
        if (entMatch) {
          trail = entMatch[1] + trail;
          rawUrl = rawUrl.slice(0, rawUrl.length - entMatch[1].length);
          continue;
        }
        if (rawUrl.charAt(rawUrl.length - 1) === ';') {
          trail = ';' + trail;
          rawUrl = rawUrl.slice(0, -1);
          continue;
        }
        break;
      }
      if (!rawUrl) return full;
      try {
        var u = new URL(rawUrl, location.href);
        if (u.origin === location.origin) return full;
        var h = u.hostname.toLowerCase().replace(/\.+$/, '');
        if (h === 'fonts.googleapis.com') return pre + o + '/__agy_assets/empty.css' + trail;
        if (H.indexOf(h) !== -1) return pre + o + '/__agy_ext_raw/' + h + u.pathname + u.search + u.hash + trail;
        if (isNoopUrl(u.href) || isBlk(u.href)) return pre + o + '/__agy_assets/noop/blocked' + trail;
      } catch (e) {}
      return full;
    });
  }

  function isNoopUrl(v) {
    if (typeof v !== 'string' || !v) return false;
    try {
      var u = new URL(v, location.href);
      if (u.pathname === '/__agy_assets/noop' || u.pathname.indexOf('/__agy_assets/noop/') === 0) return true;
      if (u.hostname === '127.0.0.1' && u.port === '0') return true;
      return false;
    } catch (e) {
      return v.indexOf('/__agy_assets/noop/') !== -1 || v.indexOf('127.0.0.1:0/') !== -1;
    }
  }

  var BLK_DOMAINS = [
    'google.com',
    'googleapis.com',
    'withgoogle.com',
    'gstatic.com',
    'googleusercontent.com',
    'ggpht.com',
    'googletagmanager.com',
    'google-analytics.com',
  ];

  function isBlk(v) {
    if (typeof v !== 'string' || !v) return false;
    try {
      var u = new URL(v, location.href);
      if (u.origin === location.origin) return false;
      var h = u.hostname.toLowerCase().replace(/\.+$/, '');
      if (B.indexOf(h) !== -1) return true;
      for (var i = 0; i < BLK_DOMAINS.length; i++) {
        var d = BLK_DOMAINS[i];
        if (h === d || h.endsWith('.' + d)) return true;
      }
      return false;
    } catch (e) {
      return false;
    }
  }

  function isSameOrigin(v) {
    try {
      var u = new URL(String(v), location.href);
      if (u.protocol === 'ws:' || u.protocol === 'wss:') {
        return (
          u.host === location.host &&
          ((location.protocol === 'https:' && u.protocol === 'wss:') ||
            (location.protocol === 'http:' && u.protocol === 'ws:'))
        );
      }
      return u.origin === location.origin;
    } catch (e) {
      return false;
    }
  }

  function hookProp(proto, prop, fn) {
    if (!proto) return;
    var d = Object.getOwnPropertyDescriptor(proto, prop);
    if (d && d.set) {
      Object.defineProperty(proto, prop, {
        get: function () {
          return d.get.call(this);
        },
        set: function (v) {
          return d.set.call(this, fn(v));
        },
        configurable: true,
      });
    }
  }

  // Safely parse HTML srcset without splitting commas inside data:image/...;base64,... URIs
  function rwSrcset(v) {
    if (typeof v !== 'string' || !v.trim()) return v;
    var out = [];
    var i = 0;
    var n = v.length;
    while (i < n) {
      while (i < n && (v[i] === ' ' || v[i] === '\t' || v[i] === '\r' || v[i] === '\n' || v[i] === ',')) i++;
      if (i >= n) break;
      var urlStart = i;
      var isData = /^data:/i.test(v.slice(urlStart, urlStart + 5));
      var seenDataComma = false;
      while (i < n && !/\s/.test(v[i])) {
        if (v[i] === ',') {
          if (isData && !seenDataComma) {
            seenDataComma = true;
          } else {
            break;
          }
        }
        i++;
      }
      var rawUrl = v.slice(urlStart, i);
      var descStart = i;
      while (i < n && v[i] !== ',') i++;
      var desc = v.slice(descStart, i).trim();
      var fixedUrl = /^data:/i.test(rawUrl) ? rawUrl : rw(rawUrl);
      out.push(desc ? fixedUrl + ' ' + desc : fixedUrl);
      if (i < n && v[i] === ',') i++;
    }
    return out.join(', ');
  }

  hookProp(typeof HTMLImageElement !== 'undefined' && HTMLImageElement.prototype, 'src', rw);
  hookProp(typeof HTMLImageElement !== 'undefined' && HTMLImageElement.prototype, 'srcset', rwSrcset);
  hookProp(typeof HTMLSourceElement !== 'undefined' && HTMLSourceElement.prototype, 'src', rw);
  hookProp(typeof HTMLSourceElement !== 'undefined' && HTMLSourceElement.prototype, 'srcset', rwSrcset);
  hookProp(typeof HTMLScriptElement !== 'undefined' && HTMLScriptElement.prototype, 'src', function (v) {
    return rw(v, 'script');
  });
  hookProp(typeof HTMLLinkElement !== 'undefined' && HTMLLinkElement.prototype, 'href', function (v) {
    return rw(v, 'link');
  });
  hookProp(typeof HTMLIFrameElement !== 'undefined' && HTMLIFrameElement.prototype, 'src', function (v) {
    return rw(v, 'iframe');
  });
  hookProp(typeof HTMLIFrameElement !== 'undefined' && HTMLIFrameElement.prototype, 'srcdoc', rwDoc);

  if (typeof Element !== 'undefined') {
    var sa = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (k, v) {
      var kl = String(k).toLowerCase();
      if (kl === 'src' && typeof HTMLScriptElement !== 'undefined' && this instanceof HTMLScriptElement) {
        v = rw(v, 'script');
      } else if (kl === 'src' && typeof HTMLIFrameElement !== 'undefined' && this instanceof HTMLIFrameElement) {
        v = rw(v, 'iframe');
      } else if (kl === 'href' && typeof HTMLLinkElement !== 'undefined' && this instanceof HTMLLinkElement) {
        v = rw(v, 'link');
      } else if (
        (kl === 'src' &&
          (this instanceof HTMLImageElement ||
            (typeof HTMLSourceElement !== 'undefined' && this instanceof HTMLSourceElement))) ||
        (kl === 'href' &&
          typeof SVGImageElement !== 'undefined' &&
          this instanceof SVGImageElement)
      ) {
        v = rw(v);
      } else if (
        kl==='srcset' &&
        (this instanceof HTMLImageElement ||
          (typeof HTMLSourceElement !== 'undefined' && this instanceof HTMLSourceElement))
      ) {
        v = rwSrcset(v);
      } else if (kl === 'srcdoc' && typeof HTMLIFrameElement !== 'undefined' && this instanceof HTMLIFrameElement) {
        v = rwDoc(v);
      }
      return sa.call(this, k, v);
    };

    if (Element.prototype.setAttributeNS) {
      var saNS = Element.prototype.setAttributeNS;
      Element.prototype.setAttributeNS = function (ns, k, v) {
        var kl = String(k).toLowerCase();
        if (
          (kl === 'href' || kl === 'xlink:href') &&
          typeof SVGImageElement !== 'undefined' &&
          this instanceof SVGImageElement
        ) {
          v = rw(v);
        }
        return saNS.call(this, ns, k, v);
      };
    }
  }

  if (typeof navigator !== 'undefined' && navigator.sendBeacon) {
    var sb = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function (u, d) {
      try {
        var p = new URL(String(u), location.href);
        if (p.origin !== location.origin) return true;
      } catch (e) {
        return true;
      }
      return sb(u, d);
    };
  }

  if (typeof window !== 'undefined' && typeof window.open === 'function') {
    var rawWinOpen = window.open.bind(window);
    window.open = function (u) {
      if (u !== undefined && u !== null) {
        var s = String(u);
        if (s.trim() && isBlk(s)) {
          return null;
        }
        arguments[0] = s;
      }
      return rawWinOpen.apply(window, arguments);
    };
  }

  // Converged Media & Audio Focus Guard:
  // 1. Keeps iOS Safari/PWA navigator.audioSession.type in 'ambient' (never escalating to
  //    'playback') so this non-player Web App mixes cleanly without killing background music
  //    or hijacking Lock Screen / Control Center Now Playing controls, while temporarily
  //    switching to 'play-and-record' during active getUserMedia({ audio }) microphone capture
  //    and restoring 'ambient' once all captured audio tracks end or stop.
  // 2. Suppresses detached zero-volume <audio> unlock probes (tracking JS-assigned volume via
  //    WeakMap because iOS Safari HTMLMediaElement.volume is read-only and always returns 1).
  // 3. Respects explicit user-initiated <video> playback (no forced mute on manual players);
  //    ensures playsInline on <video> and one-time muted fallback on explicit autoplay videos.
  // 4. Blocks non-stream media .play() and AudioContext construction/resume() while hidden
  //    (leaving muted WebRTC srcObject live streams untouched so they never freeze on return),
  //    and on background (visibilitychange/pagehide) pauses non-live media, suspends running
  //    AudioContexts (symmetrically resumed on foreground without async races), and clears
  //    MediaSession state, metadata, and action handlers cleanly.
  (function installMediaAudioFocusGuard() {
    var activeMicSessions = 0;

    function setAudioSessionType(nextType) {
      try {
        if (typeof navigator !== 'undefined' && navigator.audioSession && 'type' in navigator.audioSession) {
          if (navigator.audioSession.type !== nextType) {
            navigator.audioSession.type = nextType;
          }
        }
      } catch (e) {}
    }

    function ensureAmbientAudioSession() {
      if (activeMicSessions > 0) return;
      setAudioSessionType('ambient');
    }

    function acquireMicAudioSession() {
      activeMicSessions++;
      setAudioSessionType('play-and-record');
      var released = false;
      return function releaseMicAudioSession() {
        if (released) return;
        released = true;
        if (activeMicSessions > 0) activeMicSessions--;
        if (activeMicSessions === 0) {
          ensureAmbientAudioSession();
        }
      };
    }

    function formatAudioErr(err) {
      if (!err) return 'unknown';
      if (typeof err === 'string') return err;
      var n = err.name ? String(err.name) : '';
      var m = err.message ? String(err.message) : '';
      if (n && m) return n + ': ' + m;
      return n || m || String(err);
    }

    var mdTarget =
      typeof MediaDevices !== 'undefined' && MediaDevices.prototype && typeof MediaDevices.prototype.getUserMedia === 'function'
        ? MediaDevices.prototype
        : typeof navigator !== 'undefined' && navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === 'function'
          ? navigator.mediaDevices
          : null;
    if (mdTarget && !mdTarget.getUserMedia.__agyWrapped) {
      var origGetUserMedia = mdTarget.getUserMedia;
      var wrappedGetUserMedia = function (constraints) {
        var wantsAudio = Boolean(constraints && typeof constraints === 'object' && constraints.audio);
        if (!wantsAudio) {
          return origGetUserMedia.apply(this, arguments);
        }
        var release = acquireMicAudioSession();
        var ret;
        try {
          ret = origGetUserMedia.apply(this, arguments);
        } catch (err) {
          release();
          try {
            recErr('getUserMedia throw: ' + formatAudioErr(err));
          } catch (e) {}
          throw err;
        }
        if (!ret || typeof ret.then !== 'function') {
          release();
          return ret;
        }
        return ret.then(
          function (stream) {
            try {
              var tracks =
                stream && typeof stream.getAudioTracks === 'function' ? stream.getAudioTracks() : [];
              var liveTracks = [];
              for (var i = 0; i < tracks.length; i++) {
                if (tracks[i] && tracks[i].readyState !== 'ended') {
                  liveTracks.push(tracks[i]);
                }
              }
              if (liveTracks.length === 0) {
                release();
                return stream;
              }
              var remaining = liveTracks.length;
              var watchTrack = function (trk) {
                var trackDone = false;
                var onDone = function () {
                  if (trackDone) return;
                  trackDone = true;
                  remaining--;
                  if (remaining <= 0) {
                    release();
                  }
                };
                if (typeof trk.addEventListener === 'function') {
                  try {
                    trk.addEventListener('ended', onDone, { once: true });
                  } catch (e) {}
                }
                // Explicit track.stop() does not fire 'ended' in browsers; wrap stop() so session always restores.
                if (typeof trk.stop === 'function') {
                  var origStop = trk.stop;
                  try {
                    trk.stop = function () {
                      try {
                        return origStop.apply(this, arguments);
                      } finally {
                        onDone();
                      }
                    };
                  } catch (e) {}
                }
              };
              for (var j = 0; j < liveTracks.length; j++) {
                watchTrack(liveTracks[j]);
              }
            } catch (e) {
              release();
            }
            return stream;
          },
          function (err) {
            release();
            try {
              recErr('getUserMedia reject: ' + formatAudioErr(err));
            } catch (e) {}
            throw err;
          }
        );
      };
      wrappedGetUserMedia.__agyWrapped = true;
      try {
        mdTarget.getUserMedia = wrappedGetUserMedia;
      } catch (e) {
        try {
          Object.defineProperty(mdTarget, 'getUserMedia', {
            value: wrappedGetUserMedia,
            configurable: true,
            writable: true,
          });
        } catch (e2) {}
      }
    }

    function isDocHidden() {
      return typeof document !== 'undefined' && document.visibilityState === 'hidden';
    }

    function isMutedLiveStreamVideo(el) {
      try {
        return (
          typeof HTMLVideoElement !== 'undefined' &&
          el instanceof HTMLVideoElement &&
          el.muted === true &&
          el.srcObject != null
        );
      } catch (e) {
        return false;
      }
    }

    ensureAmbientAudioSession();

    var hasWeakMap = typeof WeakMap !== 'undefined';
    var hasWeakSet = typeof WeakSet !== 'undefined';
    var intendedMediaVolume = hasWeakMap ? new WeakMap() : null;
    var watchedMediaCleanup = hasWeakSet ? new WeakSet() : null;
    var guardAutoMutedVideos = hasWeakSet ? new WeakSet() : null;
    var bgSuspendedAudioCtxs = hasWeakSet ? new WeakSet() : null;
    var appSuspendedAudioCtxs = hasWeakSet ? new WeakSet() : null;
    var pendingGuardSuspend = hasWeakMap ? new WeakMap() : null;
    var activeMediaSet = typeof Set !== 'undefined' ? new Set() : null;
    var trackedAudioCtxs = [];
    var guardSuspendingCtx = false;
    var MEDIA_SESSION_ACTIONS = ['play', 'pause', 'seekbackward', 'seekforward', 'previoustrack', 'nexttrack', 'stop'];

    function isElementSilent(el) {
      if (!el) return true;
      try {
        var hasIntended = intendedMediaVolume && intendedMediaVolume.has(el);
        var silentIntended = hasIntended ? intendedMediaVolume.get(el) <= 0 : false;
        return silentIntended || el.volume === 0 || el.muted === true;
      } catch (e) {
        return true;
      }
    }

    function enforceVideoInlineAndAutoplayMute(el) {
      if (!el) return;
      try {
        if ('playsInline' in el && el.playsInline !== true) {
          el.playsInline = true;
        }
        var alreadyAutoMuted = guardAutoMutedVideos ? guardAutoMutedVideos.has(el) : el.__agyAutoMuted === true;
        if (el.autoplay === true && el.muted !== true && !alreadyAutoMuted) {
          if (guardAutoMutedVideos) guardAutoMutedVideos.add(el);
          else el.__agyAutoMuted = true;
          el.muted = true;
          if ('defaultMuted' in el) el.defaultMuted = true;
        }
      } catch (e) {}
    }

    function trackActiveMedia(el) {
      if (!activeMediaSet || !el) return;
      activeMediaSet.add(el);
      var alreadyBound = watchedMediaCleanup ? watchedMediaCleanup.has(el) : el.__agyMediaCleanupBound === true;
      if (typeof el.addEventListener === 'function' && !alreadyBound) {
        if (watchedMediaCleanup) watchedMediaCleanup.add(el);
        else el.__agyMediaCleanupBound = true;
        var cleanup = function () {
          activeMediaSet.delete(el);
        };
        el.addEventListener('ended', cleanup);
        el.addEventListener('pause', cleanup);
        el.addEventListener('error', cleanup);
      }
    }

    if (typeof HTMLMediaElement !== 'undefined' && HTMLMediaElement.prototype) {
      var volDesc = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, 'volume');
      if (volDesc && volDesc.set && intendedMediaVolume) {
        Object.defineProperty(HTMLMediaElement.prototype, 'volume', {
          get: function () {
            return volDesc.get ? volDesc.get.call(this) : 1;
          },
          set: function (v) {
            var res = volDesc.set.call(this, v);
            var num = Number(v);
            if (!isNaN(num) && num >= 0 && num <= 1) {
              intendedMediaVolume.set(this, num);
            }
            return res;
          },
          configurable: true,
        });
      }

      var origMediaPlay = HTMLMediaElement.prototype.play;
      if (typeof origMediaPlay === 'function') {
        HTMLMediaElement.prototype.play = function () {
          var self = this;
          try {
            var isAudio = typeof HTMLAudioElement !== 'undefined' && self instanceof HTMLAudioElement;
            var isVideo = typeof HTMLVideoElement !== 'undefined' && self instanceof HTMLVideoElement;
            var isDetached = self.isConnected === false;

            if (isVideo) {
              enforceVideoInlineAndAutoplayMute(self);
            }

            if (isDocHidden()) {
              ensureAmbientAudioSession();
              if (!isMutedLiveStreamVideo(self)) {
                return Promise.resolve();
              }
            }

            if (isAudio && isDetached && isElementSilent(self)) {
              ensureAmbientAudioSession();
              return Promise.resolve();
            }

            ensureAmbientAudioSession();
            if (!isMutedLiveStreamVideo(self)) {
              trackActiveMedia(self);
            }
          } catch (e) {}

          var ret = origMediaPlay.apply(self, arguments);
          if (ret && typeof ret.then === 'function') {
            ret.then(
              function () {},
              function () {
                try {
                  if (activeMediaSet && (self.paused !== false || self.ended === true)) {
                    activeMediaSet.delete(self);
                  }
                } catch (e) {}
              }
            );
          }
          return ret;
        };
      }
    }

    function wrapAudioContextCtor(name) {
      if (typeof window === 'undefined' || typeof Proxy === 'undefined') return;
      var OrigCtor = window[name];
      if (typeof OrigCtor !== 'function') return;
      if (OrigCtor.prototype && typeof OrigCtor.prototype.suspend === 'function' && !OrigCtor.prototype.suspend.__agyWrapped) {
        var origSuspend = OrigCtor.prototype.suspend;
        var wrappedSuspend = function () {
          if (!guardSuspendingCtx) {
            if (bgSuspendedAudioCtxs) bgSuspendedAudioCtxs.delete(this);
            if (appSuspendedAudioCtxs) appSuspendedAudioCtxs.add(this);
            if (pendingGuardSuspend) pendingGuardSuspend.delete(this);
          }
          return origSuspend.apply(this, arguments);
        };
        wrappedSuspend.__agyWrapped = true;
        try {
          OrigCtor.prototype.suspend = wrappedSuspend;
        } catch (e) {}
      }
      if (OrigCtor.prototype && typeof OrigCtor.prototype.resume === 'function' && !OrigCtor.prototype.resume.__agyWrapped) {
        var origResume = OrigCtor.prototype.resume;
        var wrappedResume = function () {
          if (isDocHidden()) {
            return Promise.resolve();
          }
          if (bgSuspendedAudioCtxs) bgSuspendedAudioCtxs.delete(this);
          if (appSuspendedAudioCtxs) appSuspendedAudioCtxs.delete(this);
          return origResume.apply(this, arguments);
        };
        wrappedResume.__agyWrapped = true;
        try {
          OrigCtor.prototype.resume = wrappedResume;
        } catch (e) {}
      }
      try {
        window[name] = new Proxy(OrigCtor, {
          construct: function (target, args) {
            // Invoke native WebIDL constructor directly without passing Proxy as newTarget;
            // Safari/WebKit rejects proxied newTarget on AudioContext with TypeError.
            var ctx;
            try {
              ctx =
                !args || args.length === 0
                  ? new target()
                  : args.length === 1
                    ? new target(args[0])
                    : Reflect.construct(target, args);
            } catch (ctorErr) {
              try {
                recErr(name + '() error: ' + formatAudioErr(ctorErr));
              } catch (e) {}
              throw ctorErr;
            }
            try {
              if (ctx && ctx.audioWorklet && typeof ctx.audioWorklet.addModule === 'function' && !ctx.audioWorklet.addModule.__agyWrapped) {
                var origAddMod = ctx.audioWorklet.addModule;
                var wrappedAddMod = function (modUrl) {
                  var pMod = origAddMod.apply(this, arguments);
                  if (pMod && typeof pMod.then === 'function') {
                    return pMod.then(
                      function (v) { return v; },
                      function (modErr) {
                        try {
                          recErr('audioWorklet.addModule(' + String(modUrl || '').slice(0, 80) + ') error: ' + formatAudioErr(modErr));
                        } catch (e) {}
                        throw modErr;
                      }
                    );
                  }
                  return pMod;
                };
                wrappedAddMod.__agyWrapped = true;
                try {
                  ctx.audioWorklet.addModule = wrappedAddMod;
                } catch (e) {}
              }
            } catch (e) {}
            try {
              if (isDocHidden() && ctx && ctx.state !== 'closed' && typeof ctx.suspend === 'function') {
                guardSuspendingCtx = true;
                try {
                  var sp = ctx.suspend();
                  if (sp && typeof sp.catch === 'function') sp.catch(function () {});
                } finally {
                  guardSuspendingCtx = false;
                }
              }
              var entry = typeof WeakRef !== 'undefined' ? new WeakRef(ctx) : ctx;
              trackedAudioCtxs.push(entry);
              if (trackedAudioCtxs.length > 32) {
                trackedAudioCtxs = trackedAudioCtxs.filter(function (it) {
                  var c = typeof WeakRef !== 'undefined' && it instanceof WeakRef ? it.deref() : it;
                  return c && c.state !== 'closed';
                });
              }
            } catch (e) {}
            return ctx;
          },
        });
      } catch (e) {}
    }

    wrapAudioContextCtor('AudioContext');
    if (typeof window !== 'undefined' && window.webkitAudioContext && window.webkitAudioContext !== window.AudioContext) {
      wrapAudioContextCtor('webkitAudioContext');
    }

    function clearMediaSessionControls() {
      if (typeof navigator === 'undefined' || !navigator.mediaSession) return;
      var ms = navigator.mediaSession;
      try {
        if ('playbackState' in ms) ms.playbackState = 'none';
      } catch (e) {}
      try {
        if ('metadata' in ms) ms.metadata = null;
      } catch (e) {}
      try {
        if (typeof ms.setActionHandler === 'function') {
          for (var i = 0; i < MEDIA_SESSION_ACTIONS.length; i++) {
            try {
              ms.setActionHandler(MEDIA_SESSION_ACTIONS[i], null);
            } catch (e) {}
          }
        }
      } catch (e) {}
    }

    function pauseElementQuietly(el) {
      if (!el || isMutedLiveStreamVideo(el)) return;
      try {
        if (!el.paused && !el.ended && typeof el.pause === 'function') {
          el.pause();
        }
      } catch (e) {}
    }

    function releaseAudioFocusForBackground() {
      try {
        if (typeof document !== 'undefined' && typeof document.querySelectorAll === 'function') {
          var nodes = document.querySelectorAll('video, audio');
          for (var i = 0; i < nodes.length; i++) {
            pauseElementQuietly(nodes[i]);
          }
        }
        if (activeMediaSet) {
          var activeList = [];
          activeMediaSet.forEach(function (el) {
            activeList.push(el);
          });
          for (var k = 0; k < activeList.length; k++) {
            pauseElementQuietly(activeList[k]);
          }
          activeMediaSet.clear();
        }
        var aliveCtxs = [];
        for (var j = 0; j < trackedAudioCtxs.length; j++) {
          var item = trackedAudioCtxs[j];
          var ctx = typeof WeakRef !== 'undefined' && item instanceof WeakRef ? item.deref() : item;
          if (!ctx || ctx.state === 'closed') continue;
          aliveCtxs.push(item);
          var userSuspended = appSuspendedAudioCtxs && appSuspendedAudioCtxs.has(ctx);
          if ((ctx.state === 'running' || ctx.state === 'interrupted') && !userSuspended && typeof ctx.suspend === 'function') {
            if (bgSuspendedAudioCtxs) bgSuspendedAudioCtxs.add(ctx);
            if (ctx.state === 'running') {
              guardSuspendingCtx = true;
              try {
                var p = ctx.suspend();
                if (p && typeof p.then === 'function') {
                  if (pendingGuardSuspend) pendingGuardSuspend.set(ctx, p);
                  (function (c, pr) {
                    pr.then(
                      function () {
                        if (pendingGuardSuspend && pendingGuardSuspend.get(c) === pr) pendingGuardSuspend.delete(c);
                      },
                      function () {
                        if (pendingGuardSuspend && pendingGuardSuspend.get(c) === pr) pendingGuardSuspend.delete(c);
                      }
                    );
                  })(ctx, p);
                }
              } catch (e) {} finally {
                guardSuspendingCtx = false;
              }
            }
          }
        }
        trackedAudioCtxs = aliveCtxs;
        clearMediaSessionControls();
        ensureAmbientAudioSession();
      } catch (e) {}
    }

    function tryResumeCtxIfStillEligible(ctx) {
      try {
        if (isDocHidden() || !ctx || ctx.state === 'closed') return;
        if (appSuspendedAudioCtxs && appSuspendedAudioCtxs.has(ctx)) return;
        if ((ctx.state === 'suspended' || ctx.state === 'interrupted') && typeof ctx.resume === 'function') {
          var p = ctx.resume();
          if (p && typeof p.catch === 'function') p.catch(function () {});
        }
      } catch (e) {}
    }

    function resumeBgSuspendedAudioContexts() {
      try {
        if (isDocHidden() || !bgSuspendedAudioCtxs) return;
        for (var j = 0; j < trackedAudioCtxs.length; j++) {
          var item = trackedAudioCtxs[j];
          var ctx = typeof WeakRef !== 'undefined' && item instanceof WeakRef ? item.deref() : item;
          if (!ctx || ctx.state === 'closed') continue;
          if (bgSuspendedAudioCtxs.has(ctx)) {
            bgSuspendedAudioCtxs.delete(ctx);
            var inflight = pendingGuardSuspend && pendingGuardSuspend.get(ctx);
            if (inflight && typeof inflight.then === 'function') {
              (function (c) {
                inflight.then(
                  function () { tryResumeCtxIfStillEligible(c); },
                  function () { tryResumeCtxIfStillEligible(c); }
                );
              })(ctx);
            } else {
              tryResumeCtxIfStillEligible(ctx);
            }
          }
        }
      } catch (e) {}
    }

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      // Capture native HTML autoplay and native controls playback that bypass JS .play()
      document.addEventListener(
        'play',
        function (ev) {
          var el = ev && ev.target;
          if (!el) return;
          var isVideo = typeof HTMLVideoElement !== 'undefined' && el instanceof HTMLVideoElement;
          var isAudio = typeof HTMLAudioElement !== 'undefined' && el instanceof HTMLAudioElement;
          if (!isVideo && !isAudio) return;
          if (isVideo) {
            enforceVideoInlineAndAutoplayMute(el);
          }
          if (isDocHidden()) {
            if (!isMutedLiveStreamVideo(el)) {
              pauseElementQuietly(el);
              clearMediaSessionControls();
            }
            ensureAmbientAudioSession();
            return;
          }
          ensureAmbientAudioSession();
          if (!isMutedLiveStreamVideo(el)) {
            trackActiveMedia(el);
          }
        },
        true
      );

      document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'hidden') {
          releaseAudioFocusForBackground();
        } else if (document.visibilityState === 'visible') {
          resumeBgSuspendedAudioContexts();
        }
      });
    }
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('pagehide', releaseAudioFocusForBackground);
      window.addEventListener('pageshow', function () {
        if (!isDocHidden()) resumeBgSuspendedAudioContexts();
      });
    }
  })();

  // =========================================================================
  // 2. Cross-device fault detection, offline circuit breaker, and floating status/refresh orb
  // =========================================================================

  var errs = [];
  // Prefer server-injected baseline csrfHash to prevent false-online deadlock if Hub restarts within 1.2s of page load
  var initialCsrfHash =
    typeof window !== 'undefined' && typeof window.__AGY_CSRF_HASH__ === 'string'
      ? window.__AGY_CSRF_HASH__
      : null;
  var csrfHash = initialCsrfHash || null;
  var pollTmr = null;
  var firstPollTmr = null;
  var verifyTmr = null;
  var resumeRetryTmr = null;
  var bannerHideTmr = null;
  var unloadResetTmr = null;
  var bannerKind = '';
  var lastHiddenAt = 0;
  var resumeGraceUntil = 0;
  var resumeFailOnce = false;
  var unloading = false;
  var errBurst = [];
  var bannerEl = null;
  var panelEl = null;
  var ptrEl = null;
  var fabEl = null;
  var fabState = 'ok';
  var panelOpenedAt = 0;
  var downMode = false;
  var healthBusy = false;
  var inFlightHealth = null;
  var hcSeq = 0;
  var lastHealthAt = 0;
  var downWaiters = [];
  var replayingNow = false;
  var reloadDismissedForHash = '';
  var lastRotatedCsrfHash = '';
  var syncStaleSteps = 0;
  var syncOtherStale = 0;
  var syncTotalStale = 0;
  var syncBusyCount = 0;
  var syncStaleCids = {};
  var syncHasStaleMap = false;
  var syncLockedCids = {};
  var syncCurrentLocked = false;
  var syncLastFetchedCid = '';
  var syncPendingRefetch = false;
  var syncLockClearedAt = {};
  var staleRowObs = null;
  var staleRowTmr = null;
  var syncInFlight = false;
  var syncRefreshBusy = false;
  var syncBusySource = '';
  var takeoverBusy = false;
  var takeoverPhase = '';
  var syncPollTmr = null;
  var lastSyncCheckAt = 0;
  var plannedRestartUntil = 0;
  var plannedRestartPollTmr = null;
  var bypassReloadThrottleOnce = false;
  var syncModalEl = null;
  var projSyncBtnEl = null;
  var syncBtnEl = null;
  var syncTakeoverBtnEl = null;
  var syncForceBtnEl = null;
  var syncStatusHintEl = null;
  var syncChannel = null;
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      syncChannel = new BroadcastChannel('__agy_sync');
      syncChannel.onmessage = function (ev) {
        var msg = ev && ev.data;
        if (msg && msg.type === 'PLANNED_RESTART' && typeof msg.until === 'number') {
          if (!unloading) {
            enterPlannedRestart(false, msg.until);
          }
        }
      };
    } catch (e) {
      syncChannel = null;
    }
  }

  function isPlannedRestart() {
    return plannedRestartUntil > 0 && Date.now() < plannedRestartUntil;
  }

  function currentConversationId() {
    try {
      var p = String((location && location.pathname) || '');
      var m = /^\/(?:c|chat)\/([A-Za-z0-9._-]+)/.exec(p);
      if (m) return m[1];
      if (location && location.search && typeof URLSearchParams !== 'undefined') {
        var q = String(new URLSearchParams(location.search).get('conversationId') || '').trim();
        if (q && /^[A-Za-z0-9._-]+$/.test(q)) return q;
      }
      return '';
    } catch (e) {
      return '';
    }
  }

  function getDraftText() {
    if (typeof document === 'undefined' || typeof document.querySelectorAll !== 'function') return '';
    try {
      var nodes = document.querySelectorAll(
        'textarea,[contenteditable="true"],[contenteditable=""],[contenteditable="plaintext-only"]'
      );
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        if (!el) continue;
        if (el.disabled || el.readOnly) continue;
        if (el.getAttribute) {
          if (el.getAttribute('aria-hidden') === 'true' || el.getAttribute('aria-disabled') === 'true') continue;
        }
        var cls = String(el.className || '');
        if (cls.indexOf('xterm-helper-textarea') !== -1) continue;
        if (el.closest && el.closest('#__agy_panel,#__agy_banner,#__agy_projpanel,#__agy_sync_modal')) continue;
        if (typeof el.getBoundingClientRect === 'function') {
          var r = el.getBoundingClientRect();
          if (!r || r.width <= 0 || r.height <= 0) continue;
        }
        if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
          try {
            var cs = window.getComputedStyle(el);
            if (cs && (cs.visibility === 'hidden' || cs.display === 'none' || cs.opacity === '0')) continue;
          } catch (e2) {}
        }
        var raw =
          typeof el.value === 'string'
            ? el.value
            : typeof el.innerText === 'string'
              ? el.innerText
              : String(el.textContent || '');
        var clean = raw.replace(/[\u200B-\u200D\uFEFF]/g, '').trim();
        if (clean) return clean;
      }
    } catch (e) {}
    return '';
  }

  function hasDraft() {
    return !!getDraftText();
  }

  function copyTextSafe(txt) {
    if (!txt) return Promise.resolve(false);
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard
          .writeText(txt)
          .then(function () {
            return true;
          })
          .catch(function () {
            return fallbackCopyText(txt);
          });
      }
    } catch (e) {}
    return Promise.resolve(fallbackCopyText(txt));
  }

  function showDraftRotatedBanner(customMsg) {
    var msg = customMsg || '连接已重置，无法直接发送 — 可复制草稿后刷新';
    showBanner(msg, 'warn', {
      kind: 'draft_rotated',
      btnText: '复制草稿并刷新',
      onAction: function () {
        var draft = getDraftText();
        copyTextSafe(draft).then(function (ok) {
          if (ok) {
            writeReloadStamp(Date.now());
            location.reload();
          } else {
            showBanner('自动复制失败，请手动复制输入框内容后再点刷新', 'warn', {
              kind: 'draft_rotated',
              btnText: '手动刷新',
              onAction: function () {
                writeReloadStamp(Date.now());
                location.reload();
              },
            });
          }
        });
      },
    });
  }

  function isAbortErr(err, sig) {
    if (sig && sig.aborted) return true;
    if (!err) return false;
    if (err.name === 'AbortError' || err.code === 20) return true;
    var m = String(err.message || err);
    return (
      m.indexOf('AbortError') !== -1 ||
      m.indexOf('The operation was aborted') !== -1 ||
      m.indexOf('The user aborted a request') !== -1 ||
      m.indexOf('Canceled') !== -1 ||
      m.indexOf('Cancelled') !== -1
    );
  }

  function isChunkLoadErr(msg) {
    if (!msg) return false;
    return /ChunkLoadError|Loading chunk [\w-]+ failed|Loading CSS chunk|Importing a module script failed|Failed to fetch dynamically imported module|error loading dynamically imported module/i.test(
      String(msg)
    );
  }

  function isIgnorableScriptErr(msg, filename) {
    if (!msg) return true;
    var s = String(msg).trim();
    if (!s || s.indexOf('ResizeObserver') !== -1) return true;
    if (isAbortErr({ message: s })) return true;
    if (filename) {
      var fn = String(filename);
      if (/^(?:chrome|moz|safari|safari-web|edge)-extension:/i.test(fn)) return true;
      if (!isSameOrigin(fn)) return true;
    }
    if (/^Script error\.?$/i.test(s) && (!filename || !isSameOrigin(filename))) return true;
    return false;
  }

  function recErr(msg) {
    if (!msg || !errs) return;
    var s = String(msg).slice(0, 220);
    if (s.indexOf('ResizeObserver') !== -1) return;
    errs.unshift(new Date().toLocaleTimeString() + ' ' + s);
    if (errs.length > 12) errs.length = 12;
  }

  // Capture console.error diagnostics into the floating status panel for mobile debugging (e.g. iOS Safari without Web Inspector).
  if (typeof console !== 'undefined' && typeof console.error === 'function' && !console.error.__agyWrapped) {
    var origConsoleErr = console.error;
    var wrappedConsoleErr = function () {
      try {
        var parts = [];
        for (var ci = 0; ci < arguments.length && ci < 4; ci++) {
          var arg = arguments[ci];
          if (arg instanceof Error) {
            parts.push((arg.name ? arg.name + ': ' : '') + (arg.message || ''));
          } else if (typeof arg === 'string') {
            parts.push(arg);
          } else if (arg && typeof arg === 'object') {
            if (arg.name || arg.message) {
              parts.push((arg.name ? String(arg.name) + ': ' : '') + String(arg.message || ''));
            } else {
              try {
                parts.push(JSON.stringify(arg).slice(0, 120));
              } catch (je) {
                parts.push(String(arg));
              }
            }
          } else if (arg !== undefined && arg !== null) {
            parts.push(String(arg));
          }
        }
        var joined = parts.join(' ').trim();
        if (joined) {
          recErr('console.error: ' + joined);
        }
      } catch (e) {}
      return origConsoleErr.apply(this, arguments);
    };
    wrappedConsoleErr.__agyWrapped = true;
    try {
      console.error = wrappedConsoleErr;
    } catch (e) {}
  }

  function markResume() {
    resumeGraceUntil = Date.now() + 3500;
    resumeFailOnce = false;
  }

  function readReloadStamp() {
    try {
      var v = Number(sessionStorage.getItem('__agy_auto_reload') || 0);
      if (v > 0) return v;
    } catch (e) {}
    try {
      var m = /__agy_rl=(\d+)/.exec(String(window.name || ''));
      if (m) return Number(m[1]) || 0;
    } catch (e) {}
    return 0;
  }

  function writeReloadStamp(ts) {
    try {
      sessionStorage.setItem('__agy_auto_reload', String(ts));
      return;
    } catch (e) {}
    try {
      var base = String(window.name || '').replace(/__agy_rl=\d+;?/g, '');
      window.name = base + '__agy_rl=' + String(ts) + ';';
    } catch (e) {}
  }

  function guardedReload(reason, opts) {
    var bypassThrottle = !!(opts && opts.bypassThrottle);
    var bypassDraft = !!(opts && opts.bypassDraft);
    if (!bypassDraft && hasDraft()) {
      showDraftRotatedBanner();
      updatePanelMeta('Status: Session rotated (draft detected — copy draft and reload)');
      return false;
    }
    var last = readReloadStamp();
    if (!bypassThrottle && Date.now() - last < 15000) {
      showBanner(reason + ' — tap Reload', 'warn', { kind: 'reload_throttled' });
      updatePanelMeta('Status: Session rotated (reload throttled — tap Reload Page)');
      return false;
    }
    writeReloadStamp(Date.now());
    showBanner(reason + ' — reloading…', 'info', { showReload: false });
    setTimeout(function () {
      location.reload();
    }, bypassThrottle ? 150 : 600);
    return true;
  }

  var SVG_SYNC =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>';
  var SVG_LOADER =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>';
  var SVG_LOCK =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
  var SVG_RELOAD =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><polyline points="3 3 3 8 8 8"/></svg>';
  var SVG_HOME =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5"/></svg>';
  var SVG_ACTIVITY =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>';
  var SVG_COPY =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  var SVG_CHECK =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';
  var SVG_X =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
  var SVG_ARROW_DOWN =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/></svg>';
  var SVG_GIT_BRANCH =
    '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/></svg>';

  function ensureUI() {
    if (bannerEl || !document.body) return;
    var st = document.createElement('style');
    st.textContent = [
      '#__agy_banner{position:fixed;top:0;left:0;right:0;z-index:2147483647;display:none;justify-content:center;padding:calc(env(safe-area-inset-top,0px) + 8px) 12px 0;pointer-events:none;font-family:"Google Sans Flex","Google Sans",system-ui,-apple-system,sans-serif}',
      '#__agy_banner .box{pointer-events:auto;display:flex;align-items:center;gap:8px;max-width:94vw;background:var(--card,#131317);color:var(--foreground,#fff);border:1px solid var(--border,rgba(255,255,255,.1));border-radius:999px;padding:6px 10px 6px 12px;font-size:12.5px;box-shadow:0 8px 28px rgba(0,0,0,.45);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}',
      '#__agy_banner .dot{width:8px;height:8px;border-radius:50%;flex:none;background:#f59e0b}',
      '#__agy_banner.err .dot{background:#ef4444}',
      '#__agy_banner.ok .dot{background:#22c55e}',
      '#__agy_banner.info .dot{background:var(--primary,#2f71e3)}',
      '#__agy_banner .msg{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:52vw}',
      '#__agy_banner button{border:0;border-radius:999px;padding:4px 10px;font-size:12px;cursor:pointer;font-weight:500;flex:none;transition:opacity .15s}',
      '#__agy_banner .btn-r{background:var(--primary,#2f71e3);color:var(--primary-foreground,#fff)}',
      '#__agy_banner .btn-x{background:transparent;color:var(--muted-foreground,#87888f);padding:4px;display:inline-flex;align-items:center;justify-content:center}',
      '#__agy_banner .btn-x svg{width:13px;height:13px;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '#__agy_banner .btn-x:hover{color:var(--foreground,#fff)}',
      '#__agy_ptr{position:fixed;top:0;left:50%;transform:translate(-50%,-100%);z-index:2147483645;display:inline-flex;align-items:center;gap:6px;background:var(--card,#131317);color:var(--secondary-foreground,#bcbdc6);border:1px solid var(--border,rgba(255,255,255,.1));border-radius:999px;padding:5px 12px;font-size:12px;font-family:"Google Sans Flex","Google Sans",system-ui,-apple-system,sans-serif;box-shadow:0 6px 20px rgba(0,0,0,.4);pointer-events:none;transition:transform .12s ease}',
      '#__agy_ptr svg{width:12px;height:12px;flex:none;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '#__agy_panel{position:fixed;inset:0;z-index:2147483646;display:none;align-items:center;justify-content:center;background:rgba(0,0,0,.64);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);padding:16px;font-family:"Google Sans Flex","Google Sans",system-ui,-apple-system,sans-serif}',
      '#__agy_panel .card{width:min(400px,92vw);max-height:88vh;max-height:88dvh;overflow-y:auto;background:var(--card,#131317);color:var(--foreground,#fff);border:1px solid var(--border,rgba(255,255,255,.1));border-radius:14px;padding:16px;box-shadow:0 20px 50px rgba(0,0,0,.58)}',
      '#__agy_panel h3{margin:0 0 12px;font-size:14.5px;font-weight:600;color:var(--foreground,#fff);display:flex;justify-content:space-between;align-items:center;letter-spacing:-.01em}',
      '#__agy_panel .p-x{background:none;border:0;color:var(--muted-foreground,#87888f);display:inline-flex;align-items:center;justify-content:center;cursor:pointer;padding:4px;border-radius:6px;transition:color .15s,background .15s}',
      '#__agy_panel .p-x svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '#__agy_panel .p-x:hover{color:var(--foreground,#fff);background:rgba(255,255,255,.06)}',
      '#__agy_panel .acts{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0}',
      '#__agy_panel .acts button,#__agy_panel .cli-sync-acts button{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--border,rgba(255,255,255,.1));background:var(--secondary,rgba(255,255,255,.075));color:var(--foreground,#fff);border-radius:9px;padding:8px 10px;font-size:12.5px;font-weight:500;cursor:pointer;-webkit-tap-highlight-color:transparent;transition:background .15s,border-color .15s,color .15s,transform .12s ease,opacity .15s}',
      '#__agy_panel .cli-sync-acts button{gap:5px;font-size:12px}',
      '#__agy_panel .acts button svg,#__agy_panel .cli-sync-acts button svg{width:13px;height:13px;flex:none;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '#__agy_panel .acts button.is-spin svg,#__agy_panel .acts button.is-loading svg,#__agy_panel .cli-sync-acts button.is-spin svg,#__agy_panel .cli-sync-acts button.is-loading svg{animation:__agy_spin .7s linear infinite}',
      '#__agy_panel .acts button:hover:not(:disabled),#__agy_panel .cli-sync-acts button:hover:not(:disabled){background:rgba(255,255,255,.13)}',
      '#__agy_panel .acts button:active:not(:disabled),#__agy_panel .cli-sync-acts button:active:not(:disabled){transform:scale(.97);background:var(--primary,#2f71e3);border-color:transparent;color:var(--primary-foreground,#fff)}',
      '#__agy_panel .acts button.is-loading,#__agy_panel .cli-sync-acts button.is-loading{background:var(--primary,#2f71e3);border-color:transparent;color:var(--primary-foreground,#fff);opacity:.92;cursor:wait;pointer-events:none}',
      '#__agy_panel .acts button:disabled:not(.is-loading),#__agy_panel .cli-sync-acts button:disabled:not(.is-loading){opacity:.48;cursor:default}',
      '#__agy_panel .cli-sync-sec{margin:10px 0;padding-top:10px;border-top:1px solid var(--border,rgba(255,255,255,.08))}',
      '#__agy_panel .cli-sync-hd{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;font-size:12px;font-weight:600;color:var(--secondary-foreground,#bcbdc6)}',
      '#__agy_panel .cli-sync-hint{font-size:11px;font-weight:400;color:var(--muted-foreground,#87888f);text-align:right}',
      '#__agy_panel .cli-sync-acts{display:flex;flex-wrap:wrap;gap:8px}',
      '#__agy_panel .cli-sync-acts button.p-sync{flex:1 1 110px}',
      '#__agy_panel .cli-sync-acts button.p-sync.has-updates{background:rgba(96,165,250,.14);border-color:rgba(96,165,250,.34);color:#60a5fa}',
      '#__agy_panel .cli-sync-acts button.p-sync.has-updates:hover:not(:disabled){background:rgba(96,165,250,.22);color:#93c5fd}',
      '#__agy_panel .cli-sync-acts button.p-takeover{flex:none;background:rgba(217,164,65,.14);border-color:rgba(217,164,65,.36);color:#d9a441;display:none}',
      '#__agy_panel .cli-sync-acts button.p-takeover:hover:not(:disabled){background:rgba(217,164,65,.22);color:#eab95c}',
      '#__agy_panel .cli-sync-acts button.p-takeover:active:not(:disabled),#__agy_panel .cli-sync-acts button.p-takeover.is-loading{background:#c27803;border-color:transparent;color:#fff}',
      '#__agy_panel .cli-sync-acts button.p-sync-force{flex:none;color:var(--secondary-foreground,#bcbdc6)}',
      '#__agy_panel .push-sec{margin:10px 0;padding-top:10px;border-top:1px solid var(--border,rgba(255,255,255,.08))}',
      '#__agy_panel .push-sec .p-push-toggle{flex:1 1 120px;background:rgba(52,211,153,.14);border-color:rgba(52,211,153,.34);color:#34d399}',
      '#__agy_panel .push-sec .p-push-toggle:hover:not(:disabled){background:rgba(52,211,153,.22);color:#6ee7b7}',
      '#__agy_panel .push-sec .p-push-toggle:active:not(:disabled),#__agy_panel .push-sec .p-push-toggle.is-loading{background:#059669;border-color:transparent;color:#fff}',
      '#__agy_panel .push-sec .p-push-toggle.is-on{background:rgba(248,113,113,.14);border-color:rgba(248,113,113,.34);color:#f87171}',
      '#__agy_panel .push-sec .p-push-toggle.is-on:hover:not(:disabled){background:rgba(248,113,113,.22);color:#fca5a5}',
      '#__agy_panel .push-sec .p-push-toggle.is-on:active:not(:disabled),#__agy_panel .push-sec .p-push-toggle.is-on.is-loading{background:#dc2626;border-color:transparent;color:#fff}',
      '#__agy_panel .push-sec .p-push-test{flex:none;color:var(--secondary-foreground,#bcbdc6)}',
      '#__agy_panel .p-toggle-fab{-webkit-tap-highlight-color:transparent;transition:background .15s,border-color .15s,color .15s,transform .12s ease}',
      '#__agy_panel .p-toggle-fab:hover{background:rgba(255,255,255,.08);color:var(--foreground,#fff)}',
      '#__agy_panel .p-toggle-fab:active{transform:scale(.96);background:var(--primary,#2f71e3);border-color:transparent;color:var(--primary-foreground,#fff)}',
      '#__agy_proj .agy-proj-sync{display:inline-flex;align-items:center;gap:4px;border:0;background:transparent;color:#60a5fa;font:500 11px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;height:18px;padding:0 5px;margin:0 -3px 0 0;border-radius:5px;cursor:pointer;flex:none;white-space:nowrap;-webkit-tap-highlight-color:transparent;transition:color .15s,background .15s}',
      '#__agy_proj .agy-proj-sync svg{width:11px;height:11px;flex:none;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '#__agy_proj .agy-proj-sync.is-spin svg{animation:__agy_spin .7s linear infinite}',
      '#__agy_proj .agy-proj-sync:hover{color:#93c5fd;background:rgba(96,165,250,.12)}',
      '#__agy_proj .agy-proj-sync.is-takeover{color:#d9a441}',
      '#__agy_proj .agy-proj-sync.is-takeover:hover{color:#eab95c;background:rgba(217,164,65,.14)}',
      '#__agy_proj .agy-proj-sync:disabled{opacity:.6;cursor:default;background:transparent}',
      '#__agy_projpanel button{display:inline-flex;align-items:center;justify-content:center;gap:5px}',
      '#__agy_projpanel button svg{width:12px;height:12px;flex:none;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round}',
      '[data-testid^="conversation-row-"][data-agy-cli-badge] > div:last-of-type{order:2}',
      '[data-testid^="conversation-row-"][data-agy-cli-badge]::after{content:attr(data-agy-cli-badge);order:1;flex:none;align-self:center;display:inline-flex;align-items:center;height:16px;margin-left:6px;margin-right:6px;padding-left:15px;color:#60a5fa;font:500 11px/16px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;pointer-events:none;background:left calc(50% + 0.5px)/11px 11px no-repeat url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 24 24\' fill=\'none\' stroke=\'%2360a5fa\' stroke-width=\'2.1\' stroke-linecap=\'round\' stroke-linejoin=\'round\'%3E%3Cpath d=\'M21 12a9 9 0 1 1-2.64-6.36\'/%3E%3Cpolyline points=\'21 3 21 9 15 9\'/%3E%3C/svg%3E")}',
      '[data-testid^="conversation-row-"][data-agy-cli-locked="1"]::after{color:#d9a441;background-image:url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 24 24\' fill=\'none\' stroke=\'%23d9a441\' stroke-width=\'2.1\' stroke-linecap=\'round\' stroke-linejoin=\'round\'%3E%3Crect x=\'4\' y=\'11\' width=\'16\' height=\'10\' rx=\'2\'/%3E%3Cpath d=\'M8 11V7a4 4 0 0 1 8 0v4\'/%3E%3C/svg%3E")}',
      '[data-testid^="conversation-row-"][data-agy-cli-locked="1"][data-agy-cli-badge=""]::after{content:"";width:12px;height:16px;padding-left:0;background-position:center}',
      '#__agy_sync_modal{position:fixed;inset:0;z-index:2147483647;display:none;align-items:center;justify-content:center;background:rgba(0,0,0,.68);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);padding:16px;font-family:"Google Sans Flex","Google Sans",system-ui,-apple-system,sans-serif}',
      '#__agy_sync_modal .sm-card{width:min(400px,92vw);max-height:88vh;max-height:88dvh;overflow-y:auto;background:var(--card,#131317);color:var(--foreground,#fff);border:1px solid var(--border,rgba(255,255,255,.12));border-radius:14px;padding:16px;box-shadow:0 22px 54px rgba(0,0,0,.62)}',
      '#__agy_sync_modal.danger .sm-card{border-color:rgba(217,164,65,.48)}',
      '#__agy_sync_modal .sm-title{margin:0 0 10px;font-size:14.5px;font-weight:600;color:var(--foreground,#fff);letter-spacing:-.01em}',
      '#__agy_sync_modal.danger .sm-title{color:#d9a441}',
      '#__agy_sync_modal .sm-meta{display:none;margin:0 0 10px;padding:9px 11px;background:var(--muted,rgba(255,255,255,.042));border:1px solid var(--border,rgba(255,255,255,.06));border-radius:9px;font:11.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--secondary-foreground,#bcbdc6);white-space:pre-line}',
      '#__agy_sync_modal .sm-msg{margin:0 0 14px;font-size:12.5px;line-height:1.58;color:var(--secondary-foreground,#bcbdc6);white-space:pre-line}',
      '#__agy_sync_modal .sm-acts{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px}',
      '#__agy_sync_modal .sm-acts button{border:1px solid var(--border,rgba(255,255,255,.1));background:var(--secondary,rgba(255,255,255,.075));color:var(--foreground,#fff);border-radius:9px;padding:7px 14px;font-size:12.5px;font-weight:500;cursor:pointer;transition:background .15s,filter .15s}',
      '#__agy_sync_modal .sm-acts button:hover{background:rgba(255,255,255,.12)}',
      '#__agy_sync_modal .sm-acts button:disabled{opacity:.6;cursor:default}',
      '#__agy_sync_modal .sm-acts button.sm-sec{background:rgba(96,165,250,.14);border-color:rgba(96,165,250,.34);color:#60a5fa}',
      '#__agy_sync_modal .sm-acts button.sm-sec:hover{background:rgba(96,165,250,.22);color:#93c5fd}',
      '#__agy_sync_modal .sm-acts button.sm-ok{background:var(--primary,#2f71e3);border-color:transparent;color:#fff}',
      '#__agy_sync_modal .sm-acts button.sm-ok:hover{filter:brightness(1.08)}',
      '#__agy_sync_modal.danger .sm-acts button.sm-ok{background:#c27803}',
      '#__agy_panel .meta{font-size:11.5px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--secondary-foreground,#bcbdc6);line-height:1.55;background:var(--muted,rgba(255,255,255,.042));border:1px solid var(--border,rgba(255,255,255,.06));border-radius:9px;padding:10px;max-height:140px;overflow:auto;white-space:pre-wrap;word-break:break-all}',
      '@keyframes __agy_spin{to{transform:rotate(360deg)}}',
      '@keyframes __agy_pulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.35);opacity:.45}}',
      '#__agy_fab{position:fixed;z-index:2147483645;width:36px;height:36px;border-radius:999px;border:1px solid var(--border,rgba(255,255,255,.1));background:var(--card,#131317);color:var(--secondary-foreground,#bcbdc6);display:flex;align-items:center;justify-content:center;cursor:pointer;padding:0;margin:0;box-shadow:0 6px 18px rgba(0,0,0,.42);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);opacity:.48;transition:opacity .18s ease,left .18s ease,border-color .18s ease,color .18s ease;touch-action:none;user-select:none;-webkit-user-select:none;-webkit-tap-highlight-color:transparent}',
      '#__agy_fab::after{content:"";position:absolute;inset:-4px}',
      '#__agy_fab:hover,#__agy_fab.active,#__agy_fab.warn,#__agy_fab.err{opacity:.96;color:var(--foreground,#fff)}',
      '#__agy_fab.warn{border-color:rgba(245,158,11,.7)}',
      '#__agy_fab.err{border-color:rgba(239,68,68,.8)}',
      '#__agy_fab svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:2.1;stroke-linecap:round;stroke-linejoin:round;pointer-events:none}',
      '#__agy_fab.spin svg{animation:__agy_spin .65s linear infinite}',
      '#__agy_fab .fdot{position:absolute;top:2px;right:2px;width:7px;height:7px;border-radius:50%;background:#22c55e;border:1.5px solid var(--card,#131317);pointer-events:none}',
      '#__agy_fab.warn .fdot{background:#f59e0b;animation:__agy_pulse 1.5s infinite}',
      '#__agy_fab.err .fdot{background:#ef4444;animation:__agy_pulse 1.1s infinite}',
      'html,body{background-color:var(--background,#070708)!important}',
      '[data-testid="mobile-title-bar"] [data-testid="breadcrumb-segment"]{color:var(--foreground,#fff)!important;font-weight:500!important;-webkit-font-smoothing:antialiased}',
    ].join('');
    document.head.appendChild(st);

    bannerEl = document.createElement('div');
    bannerEl.id = '__agy_banner';
    bannerEl.innerHTML =
      '<div class="box"><span class="dot"></span><span class="msg"></span><button type="button" class="btn-r">刷新</button><button type="button" class="btn-x" aria-label="关闭">' +
      SVG_X +
      '</button></div>';
    bannerEl.querySelector('.btn-r').onclick = function () {
      location.reload();
    };
    bannerEl.querySelector('.btn-x').onclick = function () {
      if (bannerKind === 'draft_rotated' || bannerKind === 'reload_throttled') {
        reloadDismissedForHash = lastRotatedCsrfHash || '__any__';
      }
      hideBanner();
    };
    document.body.appendChild(bannerEl);

    ptrEl = document.createElement('div');
    ptrEl.id = '__agy_ptr';
    setBtnIconLabel(ptrEl, SVG_ARROW_DOWN, '下拉刷新', false);
    document.body.appendChild(ptrEl);

    panelEl = document.createElement('div');
    panelEl.id = '__agy_panel';
    panelEl.setAttribute('role', 'dialog');
    panelEl.setAttribute('aria-modal', 'true');
    panelEl.innerHTML =
      '<div class="card"><h3><span>连接与刷新</span><button type="button" class="p-x" aria-label="关闭">' +
      SVG_X +
      '</button></h3><div class="acts"><button type="button" class="p-reload">' +
      SVG_SYNC +
      '<span>刷新页面</span></button><button type="button" class="p-home">' +
      SVG_HOME +
      '<span>返回首页</span></button><button type="button" class="p-check">' +
      SVG_ACTIVITY +
      '<span>连接检测</span></button><button type="button" class="p-hard">' +
      SVG_RELOAD +
      '<span>强制刷新</span></button></div><div class="cli-sync-sec"><div class="cli-sync-hd"><span>CLI 会话同步</span><span class="cli-sync-hint">独立功能 · 重启前弹窗确认</span></div><div class="cli-sync-acts"><button type="button" class="p-sync">同步</button><button type="button" class="p-takeover" title="安全退出电脑端单会话 CLI 释放锁并接管">接管</button><button type="button" class="p-sync-force" title="即使未检测到新步数，也经确认后软重启 Hub 从磁盘重载">重载 Hub</button></div></div><div class="push-sec"><div class="cli-sync-hd"><span>锁屏推送通知</span><span class="cli-sync-hint p-push-hint">检测中…</span></div><div class="cli-sync-acts"><button type="button" class="p-push-toggle">开启通知</button><button type="button" class="p-push-test" disabled>测试推送</button></div></div><div style="margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:11.5px;color:var(--muted-foreground,#87888f)"><span>单击刷新 · 长按/右键菜单 · 拖拽贴边</span><button type="button" class="p-toggle-fab" style="flex:none;background:none;border:1px solid var(--border,rgba(255,255,255,.1));color:var(--secondary-foreground,#bcbdc6);border-radius:7px;padding:3px 8px;font-size:11px;cursor:pointer">隐藏</button></div><div class="meta">检测中…</div></div>';
    panelEl.addEventListener('pointerdown', function (e) {
      // Use pointerdown for backdrop click detection so releasing a >850ms long-press on the FAB does not dismiss the panel immediately
      if (e.target === panelEl) {
        panelEl.style.display = 'none';
      }
    });
    syncBtnEl = panelEl.querySelector('.p-sync');
    syncTakeoverBtnEl = panelEl.querySelector('.p-takeover');
    syncForceBtnEl = panelEl.querySelector('.p-sync-force');
    syncStatusHintEl = panelEl.querySelector('.cli-sync-hint');
    panelEl.querySelector('.p-x').onclick = function () {
      panelEl.style.display = 'none';
    };
    if (syncBtnEl) {
      syncBtnEl.onclick = function () {
        triggerCliSync({ fromPanel: true });
      };
    }
    if (syncTakeoverBtnEl) {
      syncTakeoverBtnEl.onclick = function () {
        var cid = currentConversationId();
        if (cid) triggerCliTakeover(cid, { fromPanel: true });
      };
    }
    if (syncForceBtnEl) {
      syncForceBtnEl.onclick = function () {
        triggerCliSync({ fromPanel: true, reloadAnyway: true });
      };
    }
    var actSpecs = [
      { sel: '.p-reload', icon: SVG_SYNC, label: '刷新页面' },
      { sel: '.p-home', icon: SVG_HOME, label: '返回首页' },
      { sel: '.p-check', icon: SVG_ACTIVITY, label: '连接检测' },
      { sel: '.p-hard', icon: SVG_RELOAD, label: '强制刷新' },
    ];
    function resetActButtons() {
      if (!panelEl) return;
      for (var i = 0; i < actSpecs.length; i++) {
        var b = panelEl.querySelector(actSpecs[i].sel);
        if (!b) continue;
        b.disabled = false;
        b.classList.remove('is-loading', 'is-spin');
        setBtnIconLabel(b, actSpecs[i].icon, actSpecs[i].label, false);
      }
    }
    function setActButtonLoading(btn, loadingText, lockAllActs) {
      if (!panelEl || !btn) return;
      if (lockAllActs) {
        var actBtns = panelEl.querySelectorAll('.acts button');
        for (var i = 0; i < actBtns.length; i++) {
          actBtns[i].disabled = true;
        }
      } else {
        btn.disabled = true;
      }
      btn.classList.add('is-loading');
      setBtnIconLabel(btn, SVG_LOADER, loadingText, true);
    }
    panelEl.__agyResetActs = resetActButtons;
    resetActButtons();
    panelEl.querySelector('.p-reload').onclick = function () {
      if (this.disabled) return;
      setActButtonLoading(this, '刷新中…', true);
      setTimeout(function () {
        location.reload();
      }, 60);
    };
    panelEl.querySelector('.p-home').onclick = function () {
      if (this.disabled) return;
      setActButtonLoading(this, '返回中…', true);
      setTimeout(function () {
        location.href = '/';
      }, 60);
    };
    panelEl.querySelector('.p-hard').onclick = function () {
      if (this.disabled) return;
      setActButtonLoading(this, '强刷中…', true);
      var u = new URL(location.href);
      u.searchParams.set('_r', String(Date.now()));
      setTimeout(function () {
        location.replace(u.toString());
      }, 60);
    };
    panelEl.querySelector('.p-check').onclick = function () {
      var btn = this;
      if (btn.disabled) return;
      setActButtonLoading(btn, '检测中…', false);
      var startedAt = Date.now();
      var done = function () {
        var wait = Math.max(0, 350 - (Date.now() - startedAt));
        setTimeout(function () {
          btn.disabled = false;
          btn.classList.remove('is-loading', 'is-spin');
          setBtnIconLabel(btn, SVG_ACTIVITY, '连接检测', false);
        }, wait);
      };
      var p = runHealthCheck(true);
      if (p && typeof p.then === 'function') {
        p.then(done, done);
      } else {
        done();
      }
    };
    panelEl.querySelector('.p-toggle-fab').onclick = function () {
      if (!fabEl) return;
      var hidden = fabEl.style.display === 'none';
      fabEl.style.display = hidden ? 'flex' : 'none';
      this.textContent = hidden ? '隐藏' : '显示';
    };
    document.body.appendChild(panelEl);

    syncModalEl = document.createElement('div');
    syncModalEl.id = '__agy_sync_modal';
    syncModalEl.setAttribute('role', 'dialog');
    syncModalEl.setAttribute('aria-modal', 'true');
    syncModalEl.innerHTML =
      '<div class="sm-card"><h4 class="sm-title"></h4><div class="sm-meta"></div><p class="sm-msg"></p><div class="sm-acts"><button type="button" class="sm-cancel">取消</button><button type="button" class="sm-sec" style="display:none"></button><button type="button" class="sm-ok">确认</button></div></div>';
    syncModalEl.addEventListener('pointerdown', function (e) {
      if (e.target === syncModalEl && !takeoverBusy && !syncRefreshBusy) hideSyncModal();
    });
    var smCancelBtn = syncModalEl.querySelector('.sm-cancel');
    if (smCancelBtn) {
      smCancelBtn.onclick = function () {
        if (!takeoverBusy && !syncRefreshBusy) hideSyncModal();
      };
    }
    document.body.appendChild(syncModalEl);

    fabEl = document.createElement('button');
    fabEl.id = '__agy_fab';
    fabEl.type = 'button';
    fabEl.title = 'Click to reload · Right-click or hold for menu · Drag to snap';
    fabEl.setAttribute('aria-label', 'Refresh page');
    fabEl.innerHTML =
      '<svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg><span class="fdot"></span>';

    var lastLayoutW = window.innerWidth || 375;
    var lastLayoutH = window.innerHeight || 667;
    function clampFab(left, top) {
      var w = window.innerWidth || 375;
      var h = window.innerHeight || 667;
      var m = 12;
      var sz = 38;
      var cl = Math.max(m, Math.min(w - sz - m, left));
      var ct = Math.max(54, Math.min(h - sz - 76, top));
      return [cl, ct];
    }

    function placeFabFromSaved(isResize) {
      var w = window.innerWidth || 375;
      var h = window.innerHeight || 667;
      // Skip repositioning when only viewport height shrinks significantly (virtual keyboard opening on any screen size)
      var vvShrink =
        typeof window.visualViewport !== 'undefined' &&
        window.visualViewport &&
        window.visualViewport.height > 0 &&
        lastLayoutH - window.visualViewport.height > 150;
      var widthChanged = Math.abs(w - lastLayoutW) >= 2;
      if (isResize && !widthChanged && (h < 500 || lastLayoutH - h > 150 || vvShrink)) return;
      lastLayoutW = w;
      if (h > lastLayoutH || widthChanged) lastLayoutH = h;
      var m = 12;
      var sz = 38;
      var side = 'right';
      var top = h - 188;
      try {
        var raw = localStorage.getItem('__agy_fab_pos');
        if (raw) {
          var p = JSON.parse(raw);
          if (p && (p.side === 'left' || p.side === 'right')) side = p.side;
          if (p && typeof p.ratioY === 'number') top = Math.round(p.ratioY * h);
        }
      } catch (e) {}
      var pos = clampFab(side === 'left' ? m : w - sz - m, top);
      fabEl.style.left = pos[0] + 'px';
      fabEl.style.top = pos[1] + 'px';
    }

    placeFabFromSaved(false);
    var fabResizeTmr = null;
    window.addEventListener('resize', function () {
      clearTimeout(fabResizeTmr);
      fabResizeTmr = setTimeout(function () {
        placeFabFromSaved(true);
      }, 120);
    });

    var dState = null;
    var lpTmr = null;
    var lpFired = false;
    fabEl.addEventListener('contextmenu', function (e) {
      e.preventDefault();
      if (lpFired) {
        lpFired = false;
        return;
      }
      openPanel();
    });
    fabEl.addEventListener('pointerdown', function (e) {
      if (e.button === 2) return;
      lpFired = false;
      clearTimeout(lpTmr);
      var rect = fabEl.getBoundingClientRect();
      dState = {
        id: e.pointerId,
        sx: e.clientX,
        sy: e.clientY,
        ol: rect.left,
        ot: rect.top,
        moved: false,
      };
      fabEl.classList.add('active');
      fabEl.style.transition = 'opacity .18s ease';
      try {
        fabEl.setPointerCapture(e.pointerId);
      } catch (err) {}
      lpTmr = setTimeout(function () {
        if (dState && !dState.moved) {
          lpFired = true;
          dState = null;
          fabEl.classList.remove('active');
          openPanel();
        }
      }, 450);
    });
    fabEl.addEventListener('pointermove', function (e) {
      if (!dState || e.pointerId !== dState.id) return;
      var dx = e.clientX - dState.sx;
      var dy = e.clientY - dState.sy;
      if (!dState.moved && Math.hypot(dx, dy) > 6) {
        dState.moved = true;
        clearTimeout(lpTmr);
      }
      if (dState.moved) {
        var pos = clampFab(dState.ol + dx, dState.ot + dy);
        fabEl.style.left = pos[0] + 'px';
        fabEl.style.top = pos[1] + 'px';
      }
    });
    function endDrag(e) {
      clearTimeout(lpTmr);
      if (!dState || e.pointerId !== dState.id) return;
      var stDrag = dState;
      dState = null;
      fabEl.classList.remove('active');
      fabEl.style.transition = 'opacity .18s ease,left .18s ease,border-color .18s ease';
      if (stDrag.moved) {
        var w = window.innerWidth || 375;
        var h = window.innerHeight || 667;
        var m = 12;
        var sz = 38;
        var rect = fabEl.getBoundingClientRect();
        var side = rect.left + sz / 2 < w / 2 ? 'left' : 'right';
        var snapL = side === 'left' ? m : w - sz - m;
        fabEl.style.left = snapL + 'px';
        try {
          localStorage.setItem(
            '__agy_fab_pos',
            JSON.stringify({ side: side, ratioY: rect.top / Math.max(1, h) })
          );
        } catch (err) {}
      } else if (!lpFired) {
        fabEl.classList.add('spin');
        location.reload();
      }
    }
    fabEl.addEventListener('pointerup', endDrag);
    fabEl.addEventListener('pointercancel', function () {
      clearTimeout(lpTmr);
      dState = null;
      fabEl.classList.remove('active');
    });
    document.body.appendChild(fabEl);
    setFabState(fabState);
    updateSyncIndicators();
  }

  function setFabState(s) {
    fabState = s || 'ok';
    if (!fabEl) return;
    fabEl.classList.remove('ok', 'warn', 'err');
    fabEl.classList.add(fabState);
  }

  function currentConversationStaleSteps(curCid) {
    if (!curCid) return 0;
    if (syncHasStaleMap) {
      return Object.prototype.hasOwnProperty.call(syncStaleCids, curCid)
        ? Number(syncStaleCids[curCid] || 0) || 0
        : 0;
    }
    return curCid === syncLastFetchedCid ? syncStaleSteps : 0;
  }

  function currentConversationLocked(curCid) {
    if (!curCid) return false;
    if (Object.prototype.hasOwnProperty.call(syncLockedCids, curCid) && syncLockedCids[curCid]) {
      return true;
    }
    return curCid === syncLastFetchedCid && !!syncCurrentLocked;
  }

  function hasAnyStaleCids() {
    for (var k in syncStaleCids) {
      if (Object.prototype.hasOwnProperty.call(syncStaleCids, k) && syncStaleCids[k] > 0) {
        return true;
      }
    }
    return false;
  }

  function hasAnyLockedCids() {
    for (var k in syncLockedCids) {
      if (Object.prototype.hasOwnProperty.call(syncLockedCids, k) && syncLockedCids[k]) {
        return true;
      }
    }
    return false;
  }

  function setBtnIconLabel(btn, svgMarkup, labelText, spinning) {
    if (!btn) return;
    var text = labelText ? String(labelText) : '';
    var key = (svgMarkup || '') + '|' + text + '|' + (spinning ? '1' : '0');
    if (btn.getAttribute && btn.getAttribute('data-agy-btn-sig') === key) return;
    if (btn.setAttribute) btn.setAttribute('data-agy-btn-sig', key);
    if (btn.classList) {
      if (spinning) btn.classList.add('is-spin');
      else btn.classList.remove('is-spin');
    }
    btn.textContent = '';
    while (btn.firstChild) {
      btn.removeChild(btn.firstChild);
    }
    while (btn.children && btn.children.length) {
      btn.removeChild(btn.children[0]);
    }
    if (svgMarkup) {
      var ico = document.createElement('span');
      ico.style.cssText = 'display:inline-flex;align-items:center;flex:none';
      ico.innerHTML = svgMarkup;
      btn.appendChild(ico);
    }
    if (text) {
      var lb = document.createElement('span');
      lb.textContent = text;
      btn.appendChild(lb);
    }
  }

  function updateStaleRowBadges() {
    if (typeof document === 'undefined' || typeof document.querySelectorAll !== 'function') return;
    try {
      var rows = document.querySelectorAll(
        '[data-testid^="conversation-row-"][data-cascade-id],[data-agy-cli-badge],[data-agy-cli-locked]'
      );
      for (var i = 0; i < rows.length; i++) {
        var row = rows[i];
        if (!row || typeof row.getAttribute !== 'function') continue;
        var rcid = row.getAttribute('data-cascade-id') || '';
        var steps =
          rcid && Object.prototype.hasOwnProperty.call(syncStaleCids, rcid)
            ? Number(syncStaleCids[rcid] || 0) || 0
            : 0;
        var locked = !!(rcid && Object.prototype.hasOwnProperty.call(syncLockedCids, rcid) && syncLockedCids[rcid]);
        var hasMark = locked || steps > 0;
        var want = steps > 0 ? '+' + steps : '';
        var cur = row.getAttribute('data-agy-cli-badge');
        if (hasMark) {
          if (cur !== want && typeof row.setAttribute === 'function') {
            row.setAttribute('data-agy-cli-badge', want);
          }
        } else if (cur !== null && typeof row.removeAttribute === 'function') {
          row.removeAttribute('data-agy-cli-badge');
        }
        var curLk = row.getAttribute('data-agy-cli-locked') || '';
        if (locked) {
          if (curLk !== '1' && typeof row.setAttribute === 'function') {
            row.setAttribute('data-agy-cli-locked', '1');
          }
        } else if (curLk && typeof row.removeAttribute === 'function') {
          row.removeAttribute('data-agy-cli-locked');
        }
      }
    } catch (e) {}
  }

  function scheduleStaleRowBadges() {
    if (staleRowTmr) return;
    staleRowTmr = setTimeout(function () {
      staleRowTmr = null;
      updateStaleRowBadges();
    }, 180);
  }

  function nodeHasConversationRow(n) {
    if (!n || n.nodeType !== 1) return false;
    if (typeof n.getAttribute === 'function') {
      var tid = n.getAttribute('data-testid') || '';
      if (tid.indexOf('conversation-row-') === 0) return true;
    }
    if (typeof n.querySelector === 'function') {
      try {
        if (n.querySelector('[data-testid^="conversation-row-"][data-cascade-id]')) return true;
      } catch (e) {}
    }
    return false;
  }

  var staleRowObsTarget = null;

  function findStaleObsRoot() {
    if (typeof document === 'undefined') return null;
    try {
      if (typeof document.querySelector === 'function') {
        var sampleRow = document.querySelector('[data-testid^="conversation-row-"]');
        if (sampleRow && typeof sampleRow.closest === 'function') {
          var container = sampleRow.closest('aside,nav');
          if (container) return container;
        }
        var sidebar = document.querySelector('aside,nav');
        if (sidebar) return sidebar;
      }
    } catch (e) {}
    return null;
  }

  function syncStaleRowObserver() {
    if (!hasAnyStaleCids() && !hasAnyLockedCids()) {
      if (staleRowTmr) {
        clearTimeout(staleRowTmr);
        staleRowTmr = null;
      }
      if (staleRowObs) {
        try {
          staleRowObs.disconnect();
        } catch (e) {}
        staleRowObs = null;
        staleRowObsTarget = null;
      }
      return;
    }
    var obsRoot = findStaleObsRoot();
    var targetDetached = !!(staleRowObsTarget && staleRowObsTarget.isConnected === false);
    var targetDrifted = !!(staleRowObsTarget && obsRoot && obsRoot !== staleRowObsTarget);
    if (staleRowObs && (targetDetached || targetDrifted)) {
      try {
        staleRowObs.disconnect();
      } catch (e) {}
      staleRowObs = null;
      staleRowObsTarget = null;
    }
    if (staleRowObs || typeof MutationObserver === 'undefined' || !obsRoot) {
      return;
    }
    try {
      staleRowObs = new MutationObserver(function (mutations) {
        var relevant = false;
        for (var i = 0; i < mutations.length; i++) {
          var m = mutations[i];
          if (!m) continue;
          if (m.type === 'attributes') {
            if (!m.target || nodeHasConversationRow(m.target)) {
              relevant = true;
              break;
            }
            continue;
          }
          var an = m.addedNodes;
          if (an && an.length) {
            for (var j = 0; j < an.length; j++) {
              if (nodeHasConversationRow(an[j])) {
                relevant = true;
                break;
              }
            }
          }
          if (relevant) break;
        }
        if (relevant) scheduleStaleRowBadges();
      });
      staleRowObs.observe(obsRoot, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['data-cascade-id', 'data-testid'],
      });
      staleRowObsTarget = obsRoot;
    } catch (e) {
      staleRowObs = null;
      staleRowObsTarget = null;
    }
  }

  function ensureProjSyncBtn() {
    if (projSyncBtnEl) return projSyncBtnEl;
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'agy-proj-sync';
    b.title = '同步或接管该会话的 CLI 状态（执行前弹窗确认）';
    b.onclick = function (e) {
      if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
      if (e && typeof e.preventDefault === 'function') e.preventDefault();
      projPanelHide();
      var curCid = currentConversationId();
      if (curCid && currentConversationLocked(curCid)) {
        triggerCliTakeover(curCid, { fromBar: true });
      } else {
        triggerCliSync({ fromBar: true });
      }
    };
    projSyncBtnEl = b;
    return b;
  }

  function updateProjSyncBtn() {
    var curCid = currentConversationId();
    var curSteps = currentConversationStaleSteps(curCid);
    var curLocked = currentConversationLocked(curCid);
    if (curLocked || curSteps > 0) {
      if (projEl && projEl.parentNode) {
        var b = ensureProjSyncBtn();
        var busy = !!(syncRefreshBusy || takeoverBusy);
        b.disabled = busy;
        if (curLocked) {
          b.classList.add('is-takeover');
          if (takeoverBusy) {
            b.title = takeoverPhase === 'execute' ? '正在接管 CLI 会话…' : '正在检查 CLI 占用状态…';
            b.setAttribute('aria-label', b.title);
            setBtnIconLabel(b, SVG_SYNC, '', true);
          } else {
            b.title =
              curSteps > 0
                ? 'CLI 占用且领先 ' + curSteps + ' 步，点击体检并接管'
                : '电脑端 CLI 正锁定此会话，点击体检并接管';
            b.setAttribute('aria-label', b.title);
            setBtnIconLabel(b, SVG_LOCK, curSteps > 0 ? '+' + curSteps : '', false);
          }
        } else {
          b.classList.remove('is-takeover');
          if (syncRefreshBusy) {
            b.title = '正在同步 CLI 最新消息…';
            b.setAttribute('aria-label', b.title);
            setBtnIconLabel(b, SVG_SYNC, '', true);
          } else {
            b.title = 'CLI 领先 ' + curSteps + ' 步，点击同步（重启前弹窗确认）';
            b.setAttribute('aria-label', b.title);
            setBtnIconLabel(b, SVG_SYNC, '+' + curSteps, false);
          }
        }
        b.style.display = '';
        if (b.parentNode !== projEl) {
          projEl.appendChild(b);
        }
      } else if (curCid) {
        projSched();
      }
    } else {
      if (projSyncBtnEl) {
        projSyncBtnEl.classList.remove('is-takeover');
        projSyncBtnEl.classList.remove('is-spin');
        projSyncBtnEl.style.display = 'none';
      }
      if (projEl && !projCur) {
        projDetach();
      }
    }
  }

  function updateSyncIndicators() {
    var curCid = currentConversationId();
    var curSteps = currentConversationStaleSteps(curCid);
    var curLocked = currentConversationLocked(curCid);
    updateProjSyncBtn();
    var syncLoading = !!(syncRefreshBusy && syncBusySource !== 'force');
    var forceLoading = !!(syncRefreshBusy && syncBusySource === 'force');
    if (!syncRefreshBusy) syncBusySource = '';
    if (syncBtnEl) {
      if (syncLoading) {
        syncBtnEl.disabled = true;
        syncBtnEl.classList.add('is-loading');
        syncBtnEl.classList.remove('has-updates');
        setBtnIconLabel(syncBtnEl, SVG_LOADER, '同步中…', true);
      } else {
        syncBtnEl.disabled = !!(syncRefreshBusy || takeoverBusy);
        syncBtnEl.classList.remove('is-loading');
        if (curSteps > 0) {
          syncBtnEl.classList.add('has-updates');
          setBtnIconLabel(syncBtnEl, SVG_SYNC, '同步 (+' + curSteps + ')', false);
        } else if (syncTotalStale > 0) {
          syncBtnEl.classList.add('has-updates');
          setBtnIconLabel(syncBtnEl, SVG_SYNC, '同步 (' + syncTotalStale + ')', false);
        } else {
          syncBtnEl.classList.remove('has-updates');
          setBtnIconLabel(syncBtnEl, SVG_SYNC, '同步', false);
        }
      }
    }
    if (syncTakeoverBtnEl) {
      syncTakeoverBtnEl.style.display = curLocked ? 'inline-flex' : 'none';
      syncTakeoverBtnEl.disabled = !!(takeoverBusy || syncRefreshBusy);
      if (takeoverBusy) {
        syncTakeoverBtnEl.classList.add('is-loading');
        setBtnIconLabel(syncTakeoverBtnEl, SVG_LOADER, takeoverPhase === 'execute' ? '接管中…' : '检查中…', true);
      } else {
        syncTakeoverBtnEl.classList.remove('is-loading');
        setBtnIconLabel(syncTakeoverBtnEl, SVG_LOCK, '接管', false);
      }
    }
    if (syncForceBtnEl) {
      syncForceBtnEl.disabled = !!(syncRefreshBusy || takeoverBusy);
      if (forceLoading) {
        syncForceBtnEl.classList.add('is-loading');
        setBtnIconLabel(syncForceBtnEl, SVG_LOADER, '重载中…', true);
      } else {
        syncForceBtnEl.classList.remove('is-loading');
        setBtnIconLabel(syncForceBtnEl, SVG_RELOAD, '重载 Hub', false);
      }
    }
    if (syncStatusHintEl) {
      if (curLocked) {
        syncStatusHintEl.textContent =
          curSteps > 0 ? 'CLI 领先 ' + curSteps + ' 步（已锁定）' : '当前会话被电脑端 CLI 锁定';
      } else if (syncBusyCount > 0) {
        syncStatusHintEl.textContent = 'Hub 有 ' + syncBusyCount + ' 个运行中任务';
      } else if (curSteps > 0) {
        syncStatusHintEl.textContent = '当前会话落后 ' + curSteps + ' 步';
      } else if (syncTotalStale > 0) {
        syncStatusHintEl.textContent = '列表中有 ' + syncTotalStale + ' 个会话有更新';
      } else {
        syncStatusHintEl.textContent = '独立功能 · 重启前弹窗确认';
      }
    }
  }

  function hideSyncModal() {
    if (syncModalEl) {
      syncModalEl.style.display = 'none';
      syncModalEl.classList.remove('danger');
    }
  }

  function showSyncModal(opts) {
    var o = opts || {};
    try {
      if (
        typeof document !== 'undefined' &&
        document.activeElement &&
        typeof document.activeElement.blur === 'function'
      ) {
        document.activeElement.blur();
      }
    } catch (e) {}
    ensureUI();
    if (!syncModalEl) return;
    if (o.danger) syncModalEl.classList.add('danger');
    else syncModalEl.classList.remove('danger');
    var tEl = syncModalEl.querySelector('.sm-title');
    var metaEl = syncModalEl.querySelector('.sm-meta');
    var mEl = syncModalEl.querySelector('.sm-msg');
    var cancelBtn = syncModalEl.querySelector('.sm-cancel');
    var secBtn = syncModalEl.querySelector('.sm-sec');
    var okBtn = syncModalEl.querySelector('.sm-ok');
    if (tEl) tEl.textContent = o.title || '确认软重启 Hub';
    if (metaEl) {
      if (o.meta) {
        metaEl.textContent = o.meta;
        metaEl.style.display = 'block';
      } else {
        metaEl.textContent = '';
        metaEl.style.display = 'none';
      }
    }
    if (mEl) mEl.textContent = o.message || '';
    if (cancelBtn) {
      cancelBtn.textContent = o.cancelLabel || '取消';
      cancelBtn.disabled = false;
      cancelBtn.style.display = o.hideCancel ? 'none' : '';
    }
    if (secBtn) {
      if (o.secondaryLabel) {
        secBtn.textContent = o.secondaryLabel;
        secBtn.disabled = false;
        secBtn.style.display = '';
        secBtn.onclick = function () {
          if (o.secondaryKeepOpen) {
            secBtn.disabled = true;
            secBtn.textContent = o.secondaryLoadingLabel || '同步中…';
            if (cancelBtn) cancelBtn.disabled = true;
            if (okBtn) okBtn.disabled = true;
          } else {
            hideSyncModal();
          }
          if (typeof o.onSecondary === 'function') o.onSecondary();
        };
      } else {
        secBtn.textContent = '';
        secBtn.disabled = false;
        secBtn.style.display = 'none';
        secBtn.onclick = null;
      }
    }
    if (okBtn) {
      okBtn.textContent = o.okLabel || '确认重启并同步';
      okBtn.disabled = false;
      okBtn.onclick = function () {
        if (o.keepOpen) {
          okBtn.disabled = true;
          okBtn.textContent = o.loadingLabel || '处理中…';
          if (cancelBtn) cancelBtn.disabled = true;
          if (secBtn) secBtn.disabled = true;
        } else {
          hideSyncModal();
        }
        if (typeof o.onConfirm === 'function') o.onConfirm();
      };
    }
    syncModalEl.style.display = 'flex';
    try {
      var focusTarget = o.danger && cancelBtn && !o.hideCancel ? cancelBtn : okBtn;
      if (focusTarget && typeof focusTarget.focus === 'function') focusTarget.focus();
    } catch (e) {}
  }

  function showBanner(msg, cls, opts) {
    ensureUI();
    if (!bannerEl) return;
    if (bannerHideTmr) {
      clearTimeout(bannerHideTmr);
      bannerHideTmr = null;
    }
    var c = cls || 'warn';
    bannerKind = (opts && opts.kind) || '';
    bannerEl.className = c;
    var msgEl = bannerEl.querySelector('.msg');
    if (msgEl) {
      msgEl.textContent = msg;
      if (opts && typeof opts.onMsgClick === 'function') {
        msgEl.style.cursor = 'pointer';
        msgEl.onclick = opts.onMsgClick;
      } else {
        msgEl.style.cursor = '';
        msgEl.onclick = null;
      }
    }
    var br = bannerEl.querySelector('.btn-r');
    if (br) {
      br.textContent = (opts && opts.btnText) || 'Reload';
      br.onclick =
        opts && typeof opts.onAction === 'function'
          ? opts.onAction
          : function () {
              location.reload();
            };
      br.style.display = opts && opts.showReload === false ? 'none' : '';
    }
    bannerEl.style.display = 'flex';
    // Sync/info/push banners must never override the top-right network health indicator (.fdot)
    if (c !== 'info' && bannerKind !== 'sync' && bannerKind !== 'push') {
      setFabState(c === 'ok' ? 'ok' : c === 'err' ? 'err' : 'warn');
    }
    if (opts && opts.autoHideMs > 0) {
      bannerHideTmr = setTimeout(function () {
        bannerHideTmr = null;
        hideBanner();
      }, opts.autoHideMs);
    }
  }

  function hideBanner() {
    if (bannerHideTmr) {
      clearTimeout(bannerHideTmr);
      bannerHideTmr = null;
    }
    bannerKind = '';
    if (bannerEl) bannerEl.style.display = 'none';
  }

  var onPanelOpenPushRefresh = null;
  var onRoutePresenceRefresh = null;
  var sessionStalePendingReload = false;

  function openPanel() {
    unloading = false;
    try {
      if (
        typeof document !== 'undefined' &&
        document.activeElement &&
        typeof document.activeElement.blur === 'function'
      ) {
        document.activeElement.blur();
      }
    } catch (e) {}
    ensureUI();
    if (!panelEl) return;
    panelOpenedAt = Date.now();
    if (typeof panelEl.__agyResetActs === 'function') {
      panelEl.__agyResetActs();
    }
    panelEl.style.display = 'flex';
    updateSyncIndicators();
    runHealthCheck(true);
    fetchSyncStatus(true);
    if (typeof onPanelOpenPushRefresh === 'function') {
      try {
        onPanelOpenPushRefresh();
      } catch (e) {}
    }
  }

  function updatePanelMeta(txt) {
    if (panelEl) {
      var m = panelEl.querySelector('.meta');
      if (m) m.textContent = txt;
    }
  }

  var rawFetch = typeof window !== 'undefined' && window.fetch ? window.fetch.bind(window) : null;

  function startRecoveryPoll() {
    downMode = true;
    if (verifyTmr) {
      clearTimeout(verifyTmr);
      verifyTmr = null;
    }
    if (resumeRetryTmr) {
      clearTimeout(resumeRetryTmr);
      resumeRetryTmr = null;
    }
    if (!pollTmr) {
      pollTmr = setInterval(function () {
        runHealthCheck(false, false, true);
      }, 3000);
      if (!firstPollTmr) {
        // 800ms fast initial probe (fromSuspect=true bypasses the standard 2500ms throttle)
        firstPollTmr = setTimeout(function () {
          firstPollTmr = null;
          if (downMode) runHealthCheck(false, false, true);
        }, 800);
      }
    }
  }

  function stopRecoveryPoll(replayWaiters, silentDrop) {
    var shouldReplay = replayWaiters !== false;
    var wasDown = downMode || !!pollTmr;
    downMode = false;
    resumeFailOnce = false;
    if (pollTmr) {
      clearInterval(pollTmr);
      pollTmr = null;
    }
    if (firstPollTmr) {
      clearTimeout(firstPollTmr);
      firstPollTmr = null;
    }
    if (verifyTmr) {
      clearTimeout(verifyTmr);
      verifyTmr = null;
    }
    if (resumeRetryTmr) {
      clearTimeout(resumeRetryTmr);
      resumeRetryTmr = null;
    }
    var ws = downWaiters.splice(0);
    for (var d = 0; d < ws.length; d++) {
      try {
        if (ws[d].disarm) ws[d].disarm();
      } catch (e) {}
    }
    if (silentDrop) return wasDown;
    for (var k = 0; k < ws.length; k++) {
      (function (item, idx) {
        if (shouldReplay) {
          setTimeout(function () {
            try {
              item.replay();
            } catch (e) {}
          }, idx * 40);
        } else {
          try {
            item.abort503();
          } catch (e) {}
        }
      })(ws[k], k);
    }
    return wasDown;
  }

  function scheduleVerifyHealth(delayMs) {
    if (unloading || downMode || verifyTmr) return;
    var wait = typeof delayMs === 'number' ? delayMs : 250;
    if (Date.now() < resumeGraceUntil && wait < 450) wait = 450;
    verifyTmr = setTimeout(function () {
      verifyTmr = null;
      if (!unloading && !downMode) runHealthCheck(false, false, true);
    }, wait);
  }

  function isNoiseRpc(u) {
    return (
      u.indexOf('/RecordError') !== -1 ||
      u.indexOf('/RecordObservabilityData') !== -1 ||
      u.indexOf('/RecordAnalytics') !== -1 ||
      u.indexOf('/LogClientError') !== -1
    );
  }

  function getReqCT(i, init) {
    var h = (init && init.headers) || (i && i.headers) || null;
    if (!h) return '';
    if (typeof h.get === 'function') return String(h.get('content-type') || '').toLowerCase();
    if (Array.isArray(h)) {
      for (var k = 0; k < h.length; k++) {
        if (h[k] && String(h[k][0]).toLowerCase() === 'content-type') {
          return String(h[k][1] || '').toLowerCase();
        }
      }
    } else {
      for (var p in h) {
        if (String(p).toLowerCase() === 'content-type') return String(h[p] || '').toLowerCase();
      }
    }
    return '';
  }

  function mkNoiseResp(i, init) {
    var ct = getReqCT(i, init);
    if (ct.indexOf('connect+') !== -1) {
      return new Response(new Uint8Array([2, 0, 0, 0, 2, 123, 125]), {
        status: 200,
        headers: { 'Content-Type': ct },
      });
    }
    if (ct.indexOf('proto') !== -1) {
      return new Response(new Uint8Array(0), { status: 200, headers: { 'Content-Type': ct } });
    }
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
  }

  function dispLine() {
    var mb =
      typeof document !== 'undefined' && typeof document.querySelector === 'function'
        ? document.querySelector('[data-testid="mobile-title-bar"]')
        : null;
    var mr = mb && typeof mb.getBoundingClientRect === 'function' ? mb.getBoundingClientRect() : null;
    return (
      '\nDisplay: pwa=' +
      (isStandalone ? 'yes' : 'no') +
      ' | bar=' +
      (mr ? Math.round(mr.top) + '/' + Math.round(mr.height) : 'none')
    );
  }

  function stopPlannedRestartPoll() {
    if (plannedRestartPollTmr) {
      clearInterval(plannedRestartPollTmr);
      plannedRestartPollTmr = null;
    }
  }

  function enterPlannedRestart(isInitiator, customUntil) {
    if (!isInitiator && typeof customUntil === 'number' && customUntil <= Date.now()) {
      return;
    }
    var until = typeof customUntil === 'number' && customUntil > Date.now() ? customUntil : Date.now() + 38000;
    if (until > plannedRestartUntil) plannedRestartUntil = until;
    bypassReloadThrottleOnce = true;
    if (isInitiator) {
      if (syncChannel) {
        try {
          syncChannel.postMessage({ type: 'PLANNED_RESTART', until: plannedRestartUntil });
        } catch (e) {}
      }
      if (fabEl) fabEl.classList.add('spin');
    }
    showBanner('正在同步 CLI 最新状态（约 2–4 秒）…', 'info', { showReload: false, kind: 'sync' });
    stopPlannedRestartPoll();
    plannedRestartPollTmr = setInterval(function () {
      if (unloading) {
        // Transient beforeunload/pagehide (e.g. file download or canceled navigation) only skips this tick; never kill timers or leave busy locked
        return;
      }
      if (!isPlannedRestart()) {
        stopPlannedRestartPoll();
        bypassReloadThrottleOnce = false;
        syncRefreshBusy = false;
        takeoverBusy = false;
        takeoverPhase = '';
        if (fabEl) fabEl.classList.remove('spin');
        updateSyncIndicators();
        runHealthCheck(false, false, true);
        return;
      }
      // Skip tick while a previous health probe is still in flight to prevent hcSeq discard livelock on >600ms RTT links
      if (!healthBusy) {
        runHealthCheck(false, false, true);
      }
    }, 600);
  }

  function fetchWithTimeout(url, init, timeoutMs) {
    if (!rawFetch) return Promise.reject(new Error('no_fetch'));
    var ms = typeof timeoutMs === 'number' && timeoutMs > 0 ? timeoutMs : 10000;
    var ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var reqInit = {};
    if (init && typeof init === 'object') {
      for (var k in init) {
        if (Object.prototype.hasOwnProperty.call(init, k)) reqInit[k] = init[k];
      }
    }
    if (ac) reqInit.signal = ac.signal;
    var tmr = ac
      ? setTimeout(function () {
          try {
            ac.abort();
          } catch (e) {}
        }, ms)
      : null;
    return rawFetch(url, reqInit).then(
      function (r) {
        if (tmr) clearTimeout(tmr);
        return r;
      },
      function (err) {
        if (tmr) clearTimeout(tmr);
        throw err;
      }
    );
  }

  function fetchSyncStatus(forceNow) {
    if (!rawFetch || unloading || downMode || isPlannedRestart()) return;
    if (sessionStalePendingReload && !forceNow) return;
    if (syncInFlight) {
      if (forceNow) syncPendingRefetch = true;
      return;
    }
    if (!forceNow && typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    var now = Date.now();
    if (!forceNow && now - lastSyncCheckAt < 2000) return;
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    if (!csrf) return;
    syncInFlight = true;
    syncPendingRefetch = false;
    lastSyncCheckAt = now;
    var reqStartedAt = now;
    var cid = currentConversationId();
    var reqCid = cid;
    var url = '/__agy_sync_status' + (cid ? '?cid=' + encodeURIComponent(cid) : '');
    fetchWithTimeout(
      url,
      {
        cache: 'no-store',
        headers: { 'x-codeium-csrf-token': csrf },
      },
      8000
    )
      .then(function (r) {
        if ((r.status === 401 || r.status === 403) && !downMode && !isPlannedRestart()) {
          scheduleVerifyHealth(400);
          return null;
        }
        return r.ok ? r.json() : null;
      })
      .then(function (d) {
        syncInFlight = false;
        if (d && typeof d === 'object') {
          syncLastFetchedCid = reqCid;
          syncStaleSteps = Number(d.current_stale_steps || 0) || 0;
          syncOtherStale = Number(d.other_stale_count || 0) || 0;
          syncTotalStale = Number(d.stale_count || 0) || 0;
          syncBusyCount = Number(d.hub_busy_count || 0) || 0;
          if (d.stale_cids && typeof d.stale_cids === 'object' && !Array.isArray(d.stale_cids)) {
            var nextMap = {};
            for (var sk in d.stale_cids) {
              if (Object.prototype.hasOwnProperty.call(d.stale_cids, sk) && /^[A-Za-z0-9._-]+$/.test(sk)) {
                var sv = Number(d.stale_cids[sk] || 0) || 0;
                if (sv > 0) nextMap[sk] = sv;
              }
            }
            syncStaleCids = nextMap;
            syncHasStaleMap = true;
          } else {
            syncStaleCids = {};
            syncHasStaleMap = false;
          }
          var nextLocked = {};
          if (Array.isArray(d.locked_cids)) {
            for (var li = 0; li < d.locked_cids.length; li++) {
              var lcid = String(d.locked_cids[li] || '').trim();
              if (lcid && /^[A-Za-z0-9._-]+$/.test(lcid)) {
                if (!(syncLockClearedAt[lcid] && syncLockClearedAt[lcid] > reqStartedAt)) {
                  nextLocked[lcid] = true;
                }
              }
            }
          }
          var curCleared = !!(reqCid && syncLockClearedAt[reqCid] && syncLockClearedAt[reqCid] > reqStartedAt);
          syncCurrentLocked = !!d.current_locked && !curCleared;
          if (syncCurrentLocked && reqCid) nextLocked[reqCid] = true;
          syncLockedCids = nextLocked;
          updateSyncIndicators();
          updateStaleRowBadges();
          syncStaleRowObserver();
        }
        if (syncPendingRefetch || (reqCid !== currentConversationId() && currentConversationId())) {
          syncPendingRefetch = false;
          fetchSyncStatus(true);
        }
      })
      .catch(function () {
        syncInFlight = false;
        if (syncPendingRefetch) {
          syncPendingRefetch = false;
          fetchSyncStatus(true);
        }
      });
  }

  function executeCliTakeover(cid, confirmToken, opts) {
    var o = opts || {};
    if (!rawFetch || takeoverBusy) return;
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    if (!csrf) {
      hideSyncModal();
      runHealthCheck(false, true);
      return;
    }
    takeoverBusy = true;
    takeoverPhase = 'execute';
    updateSyncIndicators();
    fetchWithTimeout(
      '/__agy_takeover/execute',
      {
        method: 'POST',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          'x-codeium-csrf-token': csrf,
        },
        body: JSON.stringify({
          cid: cid,
          confirm_token: confirmToken,
          allow_cancel_running: !!o.allowCancelRunning,
          force_hub_restart: !!o.forceHubRestart,
        }),
      },
      45000
    )
      .then(function (r) {
        return r
          .json()
          .catch(function () {
            return {};
          })
          .then(function (d) {
            return { status: r.status, data: d || {} };
          });
      })
      .then(function (res) {
        var st = res.status;
        var d = res.data || {};
        if (st === 202 && d.action === 'restarting_hub') {
          if (panelEl) panelEl.style.display = 'none';
          hideSyncModal();
          syncLockClearedAt[cid] = Date.now();
          delete syncLockedCids[cid];
          if (cid === currentConversationId()) syncCurrentLocked = false;
          enterPlannedRestart(true);
          showBanner('CLI 锁已释放，正在同步并重连 Hub（约 2–4 秒）…', 'info', {
            showReload: false,
            kind: 'sync',
          });
          return;
        }
        takeoverBusy = false;
        takeoverPhase = '';
        if (d.lock_released) {
          syncLockClearedAt[cid] = Date.now();
          delete syncLockedCids[cid];
          if (cid === currentConversationId()) syncCurrentLocked = false;
        }
        updateSyncIndicators();
        updateStaleRowBadges();
        syncStaleRowObserver();

        // Abort modal/reload for the old conversation if the user switched routes during async execution
        if (currentConversationId() !== cid) {
          hideSyncModal();
          return;
        }

        if (st === 200) {
          if (panelEl) panelEl.style.display = 'none';
          hideSyncModal();
          if (hasDraft()) {
            showDraftRotatedBanner('已成功接管 CLI 会话，刷新即可查看最新内容（可先复制草稿）');
            return;
          }
          showBanner('已成功接管 CLI 会话，正在刷新视图…', 'ok', {
            showReload: false,
            kind: 'sync',
          });
          setTimeout(function () {
            location.reload();
          }, 150);
          return;
        }
        if (st === 409 && (d.reason === 'stale_confirm_token' || d.reason === 'state_drifted')) {
          triggerCliTakeover(cid, {
            fromPanel: o.fromPanel,
            fromBar: o.fromBar,
            retryNote: '电脑端状态刚刚发生变化（或确认已超时），已重新体检，请核对后再确认。',
          });
          return;
        }
        if (st === 409 && d.reason === 'hub_busy' && d.lock_released) {
          var bc = Number(d.hub_busy_count || 1) || 1;
          showSyncModal({
            danger: true,
            title: 'CLI 锁已释放，但 Hub 有运行中任务',
            message:
              '电脑端 CLI 已安全退出并释放文件锁。\n但 Hub 当前另有 ' +
              bc +
              ' 个运行中的对话或任务，立即软重启会中断它们。\n你也可以先点取消，等 Hub 任务跑完后再点击同步刷新视图。',
            okLabel: '仍要强制重启 Hub',
            onConfirm: function () {
              triggerCliSync({ confirmRestart: true, force: true, reloadAnyway: true });
            },
          });
          return;
        }
        if (st === 409 && d.reason === 'hub_restarting') {
          if (panelEl) panelEl.style.display = 'none';
          hideSyncModal();
          enterPlannedRestart(false);
          return;
        }
        if (st === 409 && d.reason === 'cli_busy_timeout') {
          hideSyncModal();
          showBanner('电脑端 CLI 任务在 5 秒内未停止，已保留现场未强杀', 'warn', {
            showReload: false,
            autoHideMs: 4500,
            kind: 'sync',
          });
          return;
        }
        if (st === 429) {
          hideSyncModal();
          var sec = Math.max(1, Math.ceil(Number(d.cooldown_remaining_secs || 3) || 3));
          if (d.lock_released) {
            showBanner('CLI 锁已释放，Hub 重启冷却中（请 ' + sec + ' 秒后点击立即同步）', 'warn', {
              btnText: '立即同步',
              onAction: function () {
                triggerCliSync({ confirmRestart: true, reloadAnyway: true });
              },
              kind: 'sync',
            });
          } else {
            showBanner('接管冷却中，请 ' + sec + ' 秒后再试', 'warn', {
              showReload: false,
              autoHideMs: 3200,
              kind: 'sync',
            });
          }
          return;
        }
        if (st === 401 || st === 403) {
          hideSyncModal();
          runHealthCheck(false, true);
          return;
        }
        hideSyncModal();
        var takeoverErrMsg =
          d.detail || d.block_reason || d.reason || d.error || '接管失败（HTTP ' + st + '）';
        showBanner(takeoverErrMsg, 'warn', {
          showReload: false,
          autoHideMs: 4500,
          kind: 'sync',
        });
      })
      .catch(function () {
        takeoverBusy = false;
        takeoverPhase = '';
        hideSyncModal();
        updateSyncIndicators();
        showBanner('接管请求超时或网络异常，请检查连接后重试', 'warn', {
          showReload: false,
          autoHideMs: 3500,
          kind: 'sync',
        });
      });
  }

  function triggerCliTakeover(cid, opts) {
    var o = opts || {};
    if (!cid || !rawFetch || takeoverBusy || syncRefreshBusy) return;
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    if (!csrf) {
      runHealthCheck(false, true);
      return;
    }
    takeoverBusy = true;
    takeoverPhase = 'inspect';
    updateSyncIndicators();
    fetchWithTimeout(
      '/__agy_takeover/inspect',
      {
        method: 'POST',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          'x-codeium-csrf-token': csrf,
        },
        body: JSON.stringify({ cid: cid }),
      },
      10000
    )
      .then(function (r) {
        return r
          .json()
          .catch(function () {
            return {};
          })
          .then(function (d) {
            return { status: r.status, data: d || {} };
          });
      })
      .then(function (res) {
        takeoverBusy = false;
        takeoverPhase = '';
        var st = res.status;
        var d = res.data || {};
        // Guard against stale async inspect responses after route navigation to a different conversation
        if (currentConversationId() !== cid) {
          if (st === 200 && d.ok && !d.lock_held) {
            syncLockClearedAt[cid] = Date.now();
            delete syncLockedCids[cid];
            updateStaleRowBadges();
          }
          updateSyncIndicators();
          return;
        }
        if (st === 401 || st === 403) {
          hideSyncModal();
          updateSyncIndicators();
          runHealthCheck(false, true);
          return;
        }
        if (st !== 200 || !d.ok) {
          hideSyncModal();
          updateSyncIndicators();
          showBanner(d.block_reason || '无法检查 CLI 占用状态（HTTP ' + st + '）', 'warn', {
            showReload: false,
            autoHideMs: 3500,
            kind: 'sync',
          });
          return;
        }
        if (!d.lock_held) {
          hideSyncModal();
          syncLockClearedAt[cid] = Date.now();
          delete syncLockedCids[cid];
          if (cid === currentConversationId()) syncCurrentLocked = false;
          updateSyncIndicators();
          updateStaleRowBadges();
          syncStaleRowObserver();
          var staleNow = Number((d.hub_impact && d.hub_impact.hub_stale_steps) || 0) || 0;
          if (staleNow > 0) {
            triggerCliSync({ fromPanel: o.fromPanel, fromBar: o.fromBar });
          } else {
            showBanner('电脑端 CLI 已释放锁，当前可直接对话', 'ok', {
              showReload: false,
              autoHideMs: 2600,
              kind: 'sync',
            });
          }
          return;
        }

        updateSyncIndicators();
        var hi = d.hub_impact || {};
        var tc = d.target_cli || {};
        var staleSteps = Number(hi.hub_stale_steps || 0) || 0;

        if (!d.can_takeover) {
          var blockMsg = d.block_reason || '该会话当前不支持远程强制接管。';
          if (staleSteps > 0) {
            blockMsg += '\n\n检测到 CLI 领先 ' + staleSteps + ' 步，你仍可先只读同步查看最新进度。';
          }
          showSyncModal({
            danger: false,
            title: '无法远程强制接管',
            message: blockMsg,
            okLabel: staleSteps > 0 ? '仅同步只读进度' : '知道了',
            hideCancel: staleSteps <= 0,
            onConfirm: function () {
              if (staleSteps > 0) {
                triggerCliSync({ fromPanel: o.fromPanel, fromBar: o.fromBar });
              }
            },
          });
          return;
        }

        var isIdle = !!tc.is_idle;
        var metaLines = [
          '会话：' + String(cid).slice(0, 8),
          '来源：独立 CLI · PID ' + (tc.pid || '?') + ' · 仅此 1 个会话',
          '状态：' + (isIdle ? 'IDLE 空闲' : 'RUNNING 运行中'),
          '进度：' + (staleSteps > 0 ? 'CLI 领先 ' + staleSteps + ' 步' : '与当前视图一致'),
        ];
        var lines = [];
        if (o.retryNote) lines.push('状态已更新：' + o.retryNote + '\n');
        if (isIdle) {
          lines.push(
            '将安全退出电脑端该闲置 CLI 以释放锁' +
              (hi.requires_hub_restart ? '，并软重启 Hub（约 2–4 秒，SSH 隧道不断线）同步最新进度。' : '（无需重启 Hub，约 0.5 秒生效）。')
          );
          lines.push('其他终端窗口不受影响；若该 CLI 此前启过后台服务进程，可能保留运行。');
        } else {
          lines.push(
            '电脑端正在执行任务：后端会先调用官方取消接口等待 5 秒收敛回 IDLE 后再退进程（停不住则保留现场，绝不硬杀）。'
          );
          lines.push('注意：中途取消代码或 Git 操作可能留下未提交改动或 .git/index.lock。');
        }
        var hubBusy = Number(hi.hub_busy_count || 0) || 0;
        var canSyncOnly = staleSteps > 0 || !!hi.requires_hub_restart;
        if (canSyncOnly) {
          lines.push('如果只需在网页端查看最新进度、不退出电脑端 CLI，可点击「仅同步」。');
        }
        if (hubBusy > 0 && hi.requires_hub_restart) {
          lines.push('\n注意：Hub 当前另有 ' + hubBusy + ' 个运行中任务，重启会中断它们。');
        }
        if (hasDraft()) {
          lines.push('\n注意：当前输入框有未发送内容，刷新页面会清空草稿。');
        }

        showSyncModal({
          danger: !isIdle || (hubBusy > 0 && !!hi.requires_hub_restart),
          keepOpen: true,
          loadingLabel: isIdle ? '接管中…' : '停止任务中…',
          title: isIdle ? '接管电脑端 CLI 会话' : '停止运行中的 CLI 并接管',
          meta: metaLines.join('\n'),
          message: lines.join('\n'),
          secondaryLabel: canSyncOnly ? '仅同步' : '',
          secondaryKeepOpen: true,
          secondaryLoadingLabel: '同步中…',
          onSecondary: canSyncOnly
            ? function () {
                triggerCliSync({
                  fromPanel: o.fromPanel,
                  fromBar: o.fromBar,
                  confirmRestart: true,
                  force: false,
                });
              }
            : null,
          okLabel: isIdle ? (hi.requires_hub_restart ? '接管并同步' : '立即接管') : '停止任务并接管',
          onConfirm: function () {
            executeCliTakeover(cid, d.confirm_token, {
              fromPanel: o.fromPanel,
              fromBar: o.fromBar,
              allowCancelRunning: !isIdle,
              forceHubRestart: hubBusy > 0,
            });
          },
        });
      })
      .catch(function () {
        takeoverBusy = false;
        takeoverPhase = '';
        hideSyncModal();
        updateSyncIndicators();
        showBanner('检查 CLI 占用状态超时或网络异常，请重试', 'warn', {
          showReload: false,
          autoHideMs: 3500,
          kind: 'sync',
        });
      });
  }

  function triggerCliSync(opts) {
    var o = opts || {};
    if (syncRefreshBusy || takeoverBusy) return;
    if (!rawFetch) {
      hideSyncModal();
      return;
    }
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    if (!csrf) {
      hideSyncModal();
      runHealthCheck(false, true);
      return;
    }

    syncRefreshBusy = true;
    syncBusySource = o.reloadAnyway ? 'force' : 'sync';
    updateSyncIndicators();
    var reqPayload = { force: !!o.force };
    if (o.reloadAnyway) reqPayload.reload_anyway = true;
    if (o.confirmRestart) reqPayload.confirm_restart = true;
    fetchWithTimeout(
      '/__agy_hub/refresh',
      {
        method: 'POST',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          'x-codeium-csrf-token': csrf,
        },
        body: JSON.stringify(reqPayload),
      },
      25000
    )
      .then(function (r) {
        return r
          .json()
          .catch(function () {
            return {};
          })
          .then(function (d) {
            return { status: r.status, data: d || {} };
          });
      })
      .then(function (res) {
        var st = res.status;
        var d = res.data;
        if (st === 202 && d.action === 'restarting') {
          if (panelEl) panelEl.style.display = 'none';
          hideSyncModal();
          enterPlannedRestart(true);
          return;
        }
        syncRefreshBusy = false;
        updateSyncIndicators();

        if (st === 200) {
          hideSyncModal();
          syncStaleSteps = 0;
          syncTotalStale = 0;
          syncStaleCids = {};
          syncHasStaleMap = true;
          updateSyncIndicators();
          updateStaleRowBadges();
          syncStaleRowObserver();
          if (d.action === 'synced') {
            if (panelEl) panelEl.style.display = 'none';
            if (hasDraft()) {
              showDraftRotatedBanner('已同步最新 CLI 会话，刷新即可查看（可先复制草稿）');
              return;
            }
            showBanner('已无感同步新 CLI 会话（无需重启 Hub），正在刷新视图…', 'ok', {
              showReload: false,
              kind: 'sync',
            });
            setTimeout(function () {
              location.reload();
            }, 150);
            return;
          }
          showBanner('CLI 会话已是最新状态（未重启 Hub）', 'ok', {
            showReload: false,
            autoHideMs: 2400,
            kind: 'sync',
          });
          return;
        }
        if (st === 409 && d.reason === 'restart_confirm_required') {
          var sc = Number(d.stale_count || 0) || 0;
          var headLine =
            sc > 0
              ? '检测到 ' + sc + ' 个 CLI 会话有新消息。同步已加载的会话需要软重启本地 agy --hub（约 2–4 秒，SSH 隧道不断线）。'
              : '即将手动软重启本地 agy --hub（约 2–4 秒，SSH 隧道不断线）以从磁盘重新加载所有会话。';
          var impactLine = '注意：软重启会停止 Hub 内正在驻留的后台任务或子代理（外部终端里的进程不受影响）。';
          var draftLine = hasDraft() ? '\n\n注意：当前输入框有未发送内容，重启后刷新页面会清空草稿。' : '';
          showSyncModal({
            danger: false,
            title: '需要软重启 Hub 以同步 CLI 状态',
            message: headLine + '\n' + impactLine + draftLine,
            okLabel: '确认重启并同步',
            onConfirm: function () {
              triggerCliSync({
                fromPanel: o.fromPanel,
                fromPill: o.fromPill,
                reloadAnyway: o.reloadAnyway,
                confirmRestart: true,
                force: false,
              });
            },
          });
          return;
        }
        if (st === 409 && d.reason === 'hub_busy') {
          var bc = Number(d.hub_busy_count || 1) || 1;
          var draftWarn = hasDraft() ? '\n\n注意：当前输入框还有未发送内容，重启刷新后会清空草稿。' : '';
          showSyncModal({
            danger: true,
            title: '警告：Hub 有正在运行的任务',
            message:
              '检测到 Hub 当前有 ' +
              bc +
              ' 个运行中的对话或任务。\n强制软重启会立即中断它们（重启后不会自动续跑，需手动继续）。确认仍要强制重启吗？' +
              draftWarn,
            okLabel: '仍要强制重启',
            onConfirm: function () {
              triggerCliSync({
                fromPanel: o.fromPanel,
                fromPill: o.fromPill,
                reloadAnyway: o.reloadAnyway,
                confirmRestart: true,
                force: true,
              });
            },
          });
          return;
        }
        if (st === 409 && d.reason === 'restarting') {
          if (panelEl) panelEl.style.display = 'none';
          hideSyncModal();
          enterPlannedRestart(false);
          return;
        }
        if (st === 429) {
          hideSyncModal();
          var sec = Math.max(1, Math.ceil(Number(d.cooldown_remaining_secs || 3) || 3));
          showBanner('同步冷却中，请 ' + sec + ' 秒后再试', 'warn', {
            showReload: false,
            autoHideMs: 2600,
            kind: 'sync',
          });
          return;
        }
        if (st === 401 || st === 403) {
          hideSyncModal();
          runHealthCheck(false, true);
          return;
        }
        hideSyncModal();
        showBanner('CLI 同步暂不可用（HTTP ' + st + '），可稍后重试', 'warn', {
          showReload: false,
          autoHideMs: 4000,
          kind: 'sync',
        });
      })
      .catch(function () {
        syncRefreshBusy = false;
        hideSyncModal();
        updateSyncIndicators();
        showBanner('CLI 同步请求失败，请检查网络连接', 'warn', {
          showReload: false,
          autoHideMs: 3500,
          kind: 'sync',
        });
      });
  }

  function runHealthCheck(forPanel, fromAuthErr, fromSuspect) {
    if (!rawFetch) return null;
    var now = Date.now();
    var urgent = !!(forPanel || fromAuthErr || fromSuspect);
    if (!urgent && !(downMode && now - lastHealthAt >= 2000) && (healthBusy || now - lastHealthAt < 2500)) {
      return inFlightHealth;
    }
    if (inFlightHealth && !forPanel && !fromAuthErr && !(fromSuspect && now - lastHealthAt >= 500)) {
      return inFlightHealth;
    }

    var mySeq = ++hcSeq;
    healthBusy = true;
    lastHealthAt = now;
    var t0 = now;
    var ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var hcTmr = ac
      ? setTimeout(function () {
          try {
            ac.abort();
          } catch (e) {}
        }, 4000)
      : null;

    var healthPromise;
    if (fromAuthErr) {
      var refreshHeaders = { 'Content-Type': 'application/json' };
      var curCsrf =
        (typeof window !== 'undefined' && window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
      if (curCsrf) refreshHeaders['x-codeium-csrf-token'] = curCsrf;
      healthPromise = rawFetch('/__agy_health/refresh', {
        method: 'POST',
        cache: 'no-store',
        headers: refreshHeaders,
        body: '{}',
        signal: ac ? ac.signal : undefined,
      }).then(function (r) {
        if (r && (r.status === 404 || r.status === 405)) {
          return rawFetch('/__agy_health', {
            cache: 'no-store',
            signal: ac ? ac.signal : undefined,
          });
        }
        return r;
      });
    } else {
      healthPromise = rawFetch('/__agy_health', {
        cache: 'no-store',
        signal: ac ? ac.signal : undefined,
      });
    }
    var p = healthPromise
      .then(function (r) {
        if (hcTmr) {
          clearTimeout(hcTmr);
          hcTmr = null;
        }
        var ms = Date.now() - t0;
        return r
          .json()
          .catch(function () {
            return null;
          })
          .then(function (d) {
            if (inFlightHealth === p) {
              healthBusy = false;
              inFlightHealth = null;
            }
            if (mySeq !== hcSeq) return null;
            if (r.ok && d && d.ok) {
              // Reload immediately if initial page had no token (empty baseline) and backend is now ready, or if session token rotated
              var tokenMissingOnBoot = initialCsrfHash === '' && d.session_ready && d.csrf_hash;
              var tokenRotated = csrfHash && d.csrf_hash && csrfHash !== d.csrf_hash;
              if (tokenMissingOnBoot || tokenRotated) {
                var nextHash = d.csrf_hash || '';
                lastRotatedCsrfHash = nextHash;
                var wasPlanned = isPlannedRestart();
                var allowBypass = bypassReloadThrottleOnce;
                plannedRestartUntil = 0;
                bypassReloadThrottleOnce = false;
                syncRefreshBusy = false;
                takeoverBusy = false;
                takeoverPhase = '';
                if (fabEl) fabEl.classList.remove('spin');
                updateSyncIndicators();
                stopPlannedRestartPoll();
                if (allowBypass) {
                  reloadDismissedForHash = '';
                } else if (reloadDismissedForHash && reloadDismissedForHash === (nextHash || '__any__')) {
                  sessionStalePendingReload = true;
                  stopRecoveryPoll(false, false);
                  var dismissedMsg =
                    'Status: Session rotated (dismissed by user)' +
                    dispLine() +
                    '\nRecent errors: ' +
                    (errs.length ? '\n' + errs.join('\n') : 'none');
                  if (forPanel || (panelEl && panelEl.style.display === 'flex')) updatePanelMeta(dismissedMsg);
                  return dismissedMsg;
                }
                if (!allowBypass && sessionStalePendingReload && bannerKind === 'draft_rotated' && bannerEl && bannerEl.style.display === 'flex' && hasDraft()) {
                  stopRecoveryPoll(false, false);
                  var staleDraftMsg = 'Status: Session rotated (draft detected — copy draft and reload)';
                  if (forPanel || (panelEl && panelEl.style.display === 'flex')) updatePanelMeta(staleDraftMsg);
                  return staleDraftMsg;
                }
                var willReload = guardedReload(
                  tokenMissingOnBoot
                    ? 'Session ready'
                    : allowBypass
                      ? '已同步至最新 CLI 状态'
                      : 'Server restarted — session refreshed',
                  { bypassThrottle: allowBypass }
                );
                if (!willReload) {
                  sessionStalePendingReload = true;
                }
                // Only silently drop queued waiters when the page is actually reloading;
                // otherwise settle them with 503 so pending fetch() promises never hang forever.
                stopRecoveryPoll(false, wasPlanned && willReload);
                return willReload
                  ? 'Status: Session rotated — reloading…'
                  : 'Status: Session rotated — tap Reload';
              }
              if (!csrfHash && d.csrf_hash) csrfHash = d.csrf_hash;
              setFabState('ok');
              var wasDown = stopRecoveryPoll(true);
              if (wasDown) {
                showBanner('Reconnected (' + ms + 'ms)', 'ok', {
                  showReload: false,
                  autoHideMs: 2800,
                  kind: 'net',
                });
              } else if (bannerKind === 'net') {
                hideBanner();
              }
              var okSummary =
                'Status: Connected (' +
                ms +
                'ms)\nHub: ' +
                (d.hub_state || 'running') +
                ' | Session: ' +
                (d.session_ready ? 'ready' : 'pending') +
                dispLine() +
                '\nRecent errors: ' +
                (errs.length ? '\n' + errs.join('\n') : 'none');
              if (forPanel || (panelEl && panelEl.style.display === 'flex')) updatePanelMeta(okSummary);
              return okSummary;
            }
            var st = (d && d.hub_state) || 'HTTP ' + r.status;
            var pr =
              d && d.probe && typeof d.probe.required_ok === 'number'
                ? ' (' + (d.probe.consecutive_ok || 0) + '/' + d.probe.required_ok + ')'
                : '';
            if (isPlannedRestart() || st === 'soft_restarting') {
              showBanner('正在同步 CLI 最新状态（约 2–4 秒）…', 'info', { showReload: false, kind: 'sync' });
            } else {
              showBanner('Service unavailable: ' + st + pr, 'err', { kind: 'net' });
              startRecoveryPoll();
            }
            var downSummary =
              'Status: Not ready (HTTP ' +
              r.status +
              ', ' +
              ms +
              'ms)\nState: ' +
              st +
              pr +
              '\nRecent errors: ' +
              (errs.length ? '\n' + errs.join('\n') : 'none');
            if (forPanel || (panelEl && panelEl.style.display === 'flex')) updatePanelMeta(downSummary);
            return downSummary;
          });
      })
      .catch(function (e) {
        if (hcTmr) {
          clearTimeout(hcTmr);
          hcTmr = null;
        }
        if (inFlightHealth === p) {
          healthBusy = false;
          inFlightHealth = null;
        }
        if (unloading || mySeq !== hcSeq) return null;
        if (isPlannedRestart()) {
          showBanner('正在同步 CLI 最新状态（约 2–4 秒）…', 'info', { showReload: false, kind: 'sync' });
          return null;
        }
        if (fromSuspect && !forPanel && !downMode && Date.now() < resumeGraceUntil && !resumeFailOnce) {
          resumeFailOnce = true;
          if (!resumeRetryTmr) {
            resumeRetryTmr = setTimeout(function () {
              resumeRetryTmr = null;
              if (!unloading && !downMode) runHealthCheck(false, false, true);
            }, 700);
          }
          return null;
        }
        recErr('Health check failed: ' + ((e && e.message) || e));
        showBanner('Gateway unreachable or offline', 'err', { kind: 'net' });
        startRecoveryPoll();
        var errSummary = 'Status: Disconnected\nRecent errors:\n' + errs.join('\n');
        if (forPanel || (panelEl && panelEl.style.display === 'flex')) updatePanelMeta(errSummary);
        return errSummary;
      });

    inFlightHealth = p;
    return p;
  }

  function extractFetchUrl(i) {
    if (typeof i === 'string') return i;
    if (typeof URL !== 'undefined' && i instanceof URL) return i.href;
    if (i && typeof i.url === 'string') return i.url;
    return i ? String(i) : '';
  }

  function extractFetchMethod(i, init) {
    var m = (init && init.method) || (i && i.method) || 'GET';
    return String(m).toUpperCase();
  }

  function mkAbortErr() {
    try {
      if (typeof DOMException !== 'undefined') {
        return new DOMException('The operation was aborted.', 'AbortError');
      }
    } catch (e) {}
    return Object.assign(new Error('Aborted'), { name: 'AbortError' });
  }

  if (rawFetch) {
    window.fetch = function (i, init) {
      var isReplayed = replayingNow;
      replayingNow = false;
      var u = extractFetchUrl(i);
      // Rewrite allowlisted gstatic / googleusercontent / fonts URLs to same-origin proxy first, then block remaining Google domains
      var rwU = rw(u);
      if (rwU !== u) {
        u = rwU;
        if (typeof i === 'string' || (typeof URL !== 'undefined' && i instanceof URL)) {
          i = rwU;
        } else if (typeof Request !== 'undefined' && i instanceof Request) {
          try {
            i = new Request(rwU, i);
          } catch (e) {
            try {
              i = new Request(rwU, {
                method: i.method,
                headers: i.headers,
                mode: i.mode === 'navigate' ? 'same-origin' : i.mode,
                credentials: i.credentials,
                cache: i.cache,
                redirect: i.redirect,
                referrer: i.referrer,
                referrerPolicy: i.referrerPolicy,
                integrity: i.integrity,
                keepalive: i.keepalive,
                signal: i.signal,
              });
            } catch (e2) {
              i = rwU;
            }
          }
        }
      }
      if (isNoopUrl(u) || isBlk(u)) return Promise.resolve(new Response(null, { status: 204 }));
      var fetchPath = '';
      try {
        fetchPath = new URL(String(u), location.href).pathname || '';
      } catch (e) {}
      var same =
        isSameOrigin(u) &&
        fetchPath !== '/__agy_health' &&
        fetchPath.indexOf('/__agy_health/') !== 0 &&
        fetchPath.indexOf('/__agy_ext_raw/') !== 0 &&
        fetchPath.indexOf('/__agy_assets/') !== 0;
      if (same && isNoiseRpc(u)) {
        return Promise.resolve(mkNoiseResp(i, init));
      }
      var sig = (init && init.signal) || (i && i.signal) || null;
      var method = extractFetchMethod(i, init);
      if (same && downMode) {
        var mk503 = function () {
          return new Response('{"code":"unavailable","message":"agy offline circuit open"}', {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          });
        };
        if (isReplayed) {
          return Promise.resolve(mk503());
        }
        // Never blindly queue and replay non-idempotent requests (e.g. POST send/approve) while offline to avoid duplicate submissions
        if (method !== 'GET' && method !== 'HEAD') {
          return Promise.resolve(mk503());
        }
        return new Promise(function (resolve, reject) {
          if (sig && sig.aborted) {
            reject(mkAbortErr());
            return;
          }
          var done = false;
          var tmr = null;
          var entry = null;
          function cleanup() {
            if (tmr) {
              clearTimeout(tmr);
              tmr = null;
            }
            var idx = downWaiters.indexOf(entry);
            if (idx !== -1) downWaiters.splice(idx, 1);
            if (sig) {
              try {
                sig.removeEventListener('abort', onAbort);
              } catch (e) {}
            }
          }
          function onAbort() {
            if (done) return;
            done = true;
            cleanup();
            if (sig && sig.aborted) {
              reject(mkAbortErr());
            } else {
              resolve(mk503());
            }
          }
          entry = {
            disarm: function () {
              if (tmr) {
                clearTimeout(tmr);
                tmr = null;
              }
            },
            replay: function () {
              if (done) return;
              done = true;
              cleanup();
              replayingNow = true;
              try {
                var pReplay = window.fetch(i, init);
                replayingNow = false;
                pReplay.then(resolve, reject);
              } catch (errReplay) {
                replayingNow = false;
                reject(errReplay);
              }
            },
            abort503: onAbort,
          };
          if (downWaiters.length >= 64) {
            resolve(mk503());
            return;
          }
          downWaiters.push(entry);
          if (sig) {
            try {
              sig.addEventListener('abort', onAbort, { once: true });
            } catch (e) {}
          }
          tmr = setTimeout(onAbort, 4000);
        });
      }
      var reqPromise;
      var bodyVal = init && typeof init === 'object' ? init.body : null;
      var canReqGzip =
        same &&
        bodyVal != null &&
        (method === 'POST' || method === 'PUT' || method === 'PATCH') &&
        typeof CompressionStream === 'function' &&
        typeof Response === 'function' &&
        typeof Headers === 'function' &&
        typeof Uint8Array === 'function' &&
        typeof Blob === 'function';
      if (canReqGzip) {
        var rawReqBytes = null;
        var bodyWasString = false;
        try {
          if (typeof bodyVal === 'string') {
            // Account for multi-byte UTF-8 (340 CJK chars exceed 1KB) and cap string length before encoding allocation
            if (bodyVal.length >= 340 && bodyVal.length <= 8 * 1024 * 1024 && typeof TextEncoder === 'function') {
              rawReqBytes = new TextEncoder().encode(bodyVal);
              bodyWasString = true;
            }
          } else if (bodyVal instanceof ArrayBuffer) {
            if (bodyVal.byteLength >= 1024 && bodyVal.byteLength <= 8 * 1024 * 1024) {
              rawReqBytes = new Uint8Array(bodyVal);
            }
          } else if (ArrayBuffer.isView(bodyVal) && bodyVal.byteLength >= 1024 && bodyVal.byteLength <= 8 * 1024 * 1024) {
            rawReqBytes = new Uint8Array(bodyVal.buffer, bodyVal.byteOffset, bodyVal.byteLength);
          }
        } catch (e) {
          rawReqBytes = null;
        }
        if (rawReqBytes && rawReqBytes.byteLength >= 1024 && rawReqBytes.byteLength <= 8 * 1024 * 1024) {
          var reqHdrs = null;
          try {
            if (init && init.headers != null) {
              reqHdrs = new Headers(init.headers);
            } else if (typeof Request !== 'undefined' && i instanceof Request && i.headers) {
              reqHdrs = new Headers(i.headers);
            } else {
              reqHdrs = new Headers();
            }
          } catch (e) {
            reqHdrs = null;
          }
          if (reqHdrs && !reqHdrs.has('Content-Encoding')) {
            if (bodyWasString && !reqHdrs.has('Content-Type')) {
              reqHdrs.set('Content-Type', 'text/plain;charset=UTF-8');
            }
            reqPromise = (function (bytesIn, hdrsIn) {
              if (sig && sig.aborted) return Promise.reject(mkAbortErr());
              // Wrap ONLY compression in catch so fallback never wraps rawFetch (prevents replaying non-idempotent POST on network failure)
              var prepareInit;
              try {
                var cs = new CompressionStream('gzip');
                var gzStream = new Blob([bytesIn]).stream().pipeThrough(cs);
                prepareInit = new Promise(function (resolve, reject) {
                  var settled = false;
                  function onSigAbort() {
                    if (settled) return;
                    settled = true;
                    try {
                      if (gzStream && typeof gzStream.cancel === 'function') { var _c = gzStream.cancel(); if (_c && typeof _c.catch === 'function') _c.catch(function () {}); }
                    } catch (e) {}
                    reject(mkAbortErr());
                  }
                  if (sig) {
                    try {
                      sig.addEventListener('abort', onSigAbort, { once: true });
                    } catch (e) {}
                  }
                  function cleanupSig() {
                    if (sig) {
                      try {
                        sig.removeEventListener('abort', onSigAbort);
                      } catch (e) {}
                    }
                  }
                  new Response(gzStream)
                    .arrayBuffer()
                    .then(
                      function (buf) {
                        cleanupSig();
                        if (settled) return;
                        settled = true;
                        if (sig && sig.aborted) {
                          reject(mkAbortErr());
                          return;
                        }
                        var gzArr = new Uint8Array(buf);
                        if (gzArr.byteLength > 0 && gzArr.byteLength < bytesIn.byteLength) {
                          hdrsIn.set('Content-Encoding', 'gzip');
                          hdrsIn.set('X-Agy-Req-Encoding', 'gzip');
                          var nextInit = {};
                          for (var k in init) {
                            if (Object.prototype.hasOwnProperty.call(init, k)) nextInit[k] = init[k];
                          }
                          nextInit.headers = hdrsIn;
                          nextInit.body = gzArr;
                          resolve(nextInit);
                        } else {
                          resolve(init);
                        }
                      },
                      function (gzErr) {
                        cleanupSig();
                        if (settled) return;
                        settled = true;
                        if (isAbortErr(gzErr, sig)) {
                          reject(gzErr);
                        } else {
                          resolve(init);
                        }
                      }
                    );
                });
              } catch (e) {
                prepareInit = Promise.resolve(init);
              }
              return prepareInit.then(function (finalInit) {
                if (sig && sig.aborted) throw mkAbortErr();
                return rawFetch(i, finalInit);
              });
            })(rawReqBytes, reqHdrs);
          }
        }
      }
      if (!reqPromise) reqPromise = rawFetch(i, init);
      return reqPromise.then(
        function (resp) {
          if (same) {
            if (resp.status === 401 || resp.status === 403) {
              if (!isPlannedRestart()) {
                recErr('HTTP ' + resp.status + ' ' + u);
                runHealthCheck(false, true);
              }
            } else if (resp.status === 502 || resp.status === 503 || resp.status === 504) {
              var hubHdr = '';
              try {
                hubHdr =
                  resp.headers && typeof resp.headers.get === 'function'
                    ? String(resp.headers.get('X-Agy-Hub-State') || '').toLowerCase()
                    : '';
              } catch (e) {}
              if (resp.status === 503 && hubHdr === 'soft_restarting') {
                enterPlannedRestart(false);
              } else if (!isPlannedRestart()) {
                recErr('HTTP ' + resp.status + ' ' + u);
                showBanner('Service unavailable (' + resp.status + ') — retrying every 3s…', 'err', {
                  kind: 'net',
                });
                startRecoveryPoll();
              }
            }
          }
          return resp;
        },
        function (err) {
          if (same && !unloading && !isAbortErr(err, sig) && !isPlannedRestart()) {
            recErr('Request failed ' + u + ': ' + ((err && err.message) || err));
            if (typeof navigator !== 'undefined' && navigator.onLine === false) {
              showBanner('You are offline', 'warn', { showReload: false, kind: 'net' });
              startRecoveryPoll();
            } else {
              scheduleVerifyHealth(250);
            }
          }
          throw err;
        }
      );
    };
  }

  if (typeof XMLHttpRequest !== 'undefined') {
    var xo = XMLHttpRequest.prototype.open;
    var xs = XMLHttpRequest.prototype.send;
    var xh = XMLHttpRequest.prototype.setRequestHeader;
    var xa = XMLHttpRequest.prototype.abort;
    XMLHttpRequest.prototype.open = function (m, u) {
      if (this.__agyTmr) {
        clearTimeout(this.__agyTmr);
        this.__agyTmr = null;
      }
      try {
        delete this.readyState;
        delete this.status;
        delete this.statusText;
        delete this.response;
        delete this.responseText;
        delete this.getAllResponseHeaders;
        delete this.getResponseHeader;
      } catch (e) {}
      var origU = String(u);
      var wasNoop = isNoopUrl(origU);
      var fixedU = rw(origU);
      if (fixedU !== origU) {
        arguments[1] = fixedU;
      }
      // Allowlisted hosts (e.g. www.gstatic.com) rewrite to /__agy_ext_raw/... and must NOT be blocked;
      // blocked Google hosts rewrite to /__agy_assets/noop/blocked and should trigger the blocked error branch.
      var rewrittenToBlocked = !wasNoop && fixedU === '/__agy_assets/noop/blocked';
      this.__agyNoop = !rewrittenToBlocked && (wasNoop || isNoopUrl(fixedU));
      this.__agyBlk = rewrittenToBlocked || this.__agyNoop || isBlk(fixedU);
      if (!this.__agyBlk) return xo.apply(this, arguments);
      // Mirror XMLHttpRequest OPENED state (readyState === 1) for blocked/noop requests so callers inspecting
      // readyState or listening via onreadystatechange / addEventListener observe standard XHR state transitions.
      try {
        Object.defineProperty(this, 'readyState', { value: 1, configurable: true });
      } catch (e) {}
      try {
        if (typeof this.dispatchEvent === 'function' && typeof Event === 'function') {
          this.dispatchEvent(new Event('readystatechange'));
        } else if (typeof this.onreadystatechange === 'function') {
          this.onreadystatechange();
        }
      } catch (e) {}
    };
    XMLHttpRequest.prototype.setRequestHeader = function () {
      if (this.__agyBlk) return;
      return xh.apply(this, arguments);
    };
    XMLHttpRequest.prototype.abort = function () {
      if (this.__agyBlk) {
        if (this.__agyTmr) {
          clearTimeout(this.__agyTmr);
          this.__agyTmr = null;
        }
        try {
          Object.defineProperty(this, 'readyState', { value: 0, configurable: true });
        } catch (e) {}
        return;
      }
      return xa.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
      if (this.__agyBlk) {
        var self = this;
        var isNoop = !!self.__agyNoop;
        self.__agyTmr = setTimeout(function () {
          self.__agyTmr = null;
          try {
            Object.defineProperty(self, 'readyState', { value: 4, configurable: true });
            Object.defineProperty(self, 'status', { value: isNoop ? 204 : 0, configurable: true });
            Object.defineProperty(self, 'statusText', { value: isNoop ? 'No Content' : '', configurable: true });
            Object.defineProperty(self, 'response', { value: '', configurable: true });
            Object.defineProperty(self, 'responseText', { value: '', configurable: true });
            Object.defineProperty(self, 'getAllResponseHeaders', { value: function () { return ''; }, configurable: true });
            Object.defineProperty(self, 'getResponseHeader', { value: function () { return null; }, configurable: true });
          } catch (e) {}
          try {
            self.dispatchEvent(new Event('readystatechange'));
            self.dispatchEvent(new Event(isNoop ? 'load' : 'error'));
            self.dispatchEvent(new Event('loadend'));
          } catch (e) {}
        }, 0);
        return;
      }
      return xs.apply(this, arguments);
    };
  }

  if (typeof window !== 'undefined' && window.WebSocket) {
    var RawWS = window.WebSocket;
    function makeClosedWS(url, reason, delayMs) {
      var absUrl = String(url);
      try {
        var parsed = new URL(absUrl, location.href);
        if (parsed.protocol === 'http:') parsed.protocol = 'ws:';
        if (parsed.protocol === 'https:') parsed.protocol = 'wss:';
        absUrl = parsed.href;
      } catch (e) {}

      var ls = {};
      var closed = false;
      var clientClosed = false;
      var tmr = null;
      var fake = Object.create(RawWS.prototype);
      var state = 0; // CONNECTING -> CLOSED
      Object.defineProperties(fake, {
        readyState: {
          get: function () {
            return state;
          },
          configurable: true,
        },
        url: { value: absUrl, enumerable: true, configurable: true },
        binaryType: { value: 'blob', writable: true, configurable: true },
        bufferedAmount: { value: 0, configurable: true },
        extensions: { value: '', configurable: true },
        protocol: { value: '', configurable: true },
        onopen: { value: null, writable: true, enumerable: true, configurable: true },
        onmessage: { value: null, writable: true, enumerable: true, configurable: true },
        onerror: { value: null, writable: true, enumerable: true, configurable: true },
        onclose: { value: null, writable: true, enumerable: true, configurable: true },
        CONNECTING: { value: 0 },
        OPEN: { value: 1 },
        CLOSING: { value: 2 },
        CLOSED: { value: 3 },
      });
      fake.send = function () {};
      fake.addEventListener = function (t, fn, opts) {
        if (!fn) return;
        var once = !!(opts && typeof opts === 'object' && opts.once);
        var arr = (ls[t] = ls[t] || []);
        for (var i = 0; i < arr.length; i++) {
          if (arr[i].fn === fn) return;
        }
        arr.push({ fn: fn, once: once });
      };
      fake.removeEventListener = function (t, fn) {
        var a = ls[t];
        if (!a) return;
        for (var i = a.length - 1; i >= 0; i--) {
          if (a[i].fn === fn) a.splice(i, 1);
        }
      };
      fake.dispatchEvent = function (ev) {
        var a = ((ev && ls[ev.type]) || []).slice();
        for (var k = 0; k < a.length; k++) {
          if (a[k].once) fake.removeEventListener(ev.type, a[k].fn);
          try {
            if (typeof a[k].fn === 'function') a[k].fn.call(fake, ev);
            else if (a[k].fn && typeof a[k].fn.handleEvent === 'function') a[k].fn.handleEvent(ev);
          } catch (e) {}
        }
        return true;
      };
      function emitClose() {
        if (closed) return;
        closed = true;
        if (!clientClosed) {
          var errEv;
          try {
            errEv = new Event('error');
          } catch (e) {
            errEv = { type: 'error', target: fake, currentTarget: fake };
          }
          if (typeof fake.onerror === 'function') {
            try {
              fake.onerror.call(fake, errEv);
            } catch (e) {}
          }
          fake.dispatchEvent(errEv);
        }
        state = 3;
        if (tmr) {
          clearTimeout(tmr);
          tmr = null;
        }
        var ev;
        try {
          ev = new CloseEvent('close', {
            code: clientClosed ? 1000 : 1006,
            reason: reason,
            wasClean: clientClosed,
          });
        } catch (e) {
          ev = {
            type: 'close',
            code: clientClosed ? 1000 : 1006,
            reason: reason,
            wasClean: clientClosed,
            target: fake,
            currentTarget: fake,
          };
        }
        if (typeof fake.onclose === 'function') {
          try {
            fake.onclose.call(fake, ev);
          } catch (e) {}
        }
        fake.dispatchEvent(ev);
      }
      fake.close = function () {
        if (closed || clientClosed) return;
        clientClosed = true;
        if (state < 2) state = 2; // CLOSING
        if (tmr) {
          clearTimeout(tmr);
          tmr = null;
        }
        tmr = setTimeout(emitClose, 0);
      };
      tmr = setTimeout(emitClose, delayMs);
      return fake;
    }

    function GuardedWS(url, protocols) {
      // Hard-block all cross-origin WebSocket connections to close zero-Google leaks
      if (!isSameOrigin(url)) {
        return makeClosedWS(url, 'blocked_cross_origin', 0);
      }
      if (downMode) {
        return makeClosedWS(url, 'circuit_open', 3500);
      }
      var ws = protocols !== undefined ? new RawWS(url, protocols) : new RawWS(url);
      ws.addEventListener('close', function (ev) {
        if (!unloading && !isPlannedRestart() && ev && ev.code !== 1000 && ev.code !== 1001 && ev.code !== 1005) {
          recErr('WS closed code=' + ev.code);
          scheduleVerifyHealth(300);
        }
      });
      ws.addEventListener('error', function () {
        if (!unloading && !isPlannedRestart()) {
          recErr('WS error');
          scheduleVerifyHealth(350);
        }
      });
      return ws;
    }
    GuardedWS.prototype = RawWS.prototype;
    if (Object.setPrototypeOf) Object.setPrototypeOf(GuardedWS, RawWS);
    GuardedWS.CONNECTING = RawWS.CONNECTING;
    GuardedWS.OPEN = RawWS.OPEN;
    GuardedWS.CLOSING = RawWS.CLOSING;
    GuardedWS.CLOSED = RawWS.CLOSED;
    window.WebSocket = GuardedWS;
  }

  if (typeof window !== 'undefined' && window.RTCPeerConnection) {
    var RawRTC = window.RTCPeerConnection;
    function isLocalIceUrl(u) {
      if (typeof u !== 'string') return false;
      var m = /^(?:stun|turn|turns):(?:\[([0-9a-fA-F:]+)\]|([^:/?]+))(?::\d+)?(?:[/?].*)?$/i.exec(
        u.trim()
      );
      if (!m) return false;
      var host = (m[1] || m[2] || '').toLowerCase();
      if (host === 'localhost' || host === '::1') return true;
      return /^(?:127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})$/.test(
        host
      );
    }
    function filterIceConfig(cfg) {
      if (!cfg || !Array.isArray(cfg.iceServers)) return cfg;
      var filtered = [];
      for (var i = 0; i < cfg.iceServers.length; i++) {
        var srv = cfg.iceServers[i];
        if (!srv) continue;
        var rawUrls = srv.urls !== undefined ? srv.urls : srv.url;
        var urls = Array.isArray(rawUrls) ? rawUrls : rawUrls ? [rawUrls] : [];
        var keep = urls.filter(isLocalIceUrl);
        if (keep.length) {
          var cp = Object.assign({}, srv);
          cp.urls = keep;
          delete cp.url;
          filtered.push(cp);
        }
      }
      return Object.assign({}, cfg, { iceServers: filtered });
    }
    if (RawRTC.prototype && typeof RawRTC.prototype.setConfiguration === 'function') {
      var rawSetConfiguration = RawRTC.prototype.setConfiguration;
      RawRTC.prototype.setConfiguration = function (cfg) {
        return rawSetConfiguration.call(this, filterIceConfig(cfg));
      };
    }
    function GuardedRTC(cfg, cons) {
      cfg = filterIceConfig(cfg);
      return cons !== undefined ? new RawRTC(cfg, cons) : new RawRTC(cfg);
    }
    GuardedRTC.prototype = RawRTC.prototype;
    if (Object.setPrototypeOf) Object.setPrototypeOf(GuardedRTC, RawRTC);
    window.RTCPeerConnection = GuardedRTC;
  }

  function markUnloadingWithGuard() {
    unloading = true;
    clearTimeout(unloadResetTmr);
    // Auto-reset leaving flag after 5s in case user cancels leave prompt or triggers an in-page download
    unloadResetTmr = setTimeout(function () {
      unloading = false;
      if (fabEl) fabEl.classList.remove('spin');
    }, 5000);
  }

  window.addEventListener('beforeunload', markUnloadingWithGuard);
  window.addEventListener('pagehide', markUnloadingWithGuard);
  window.addEventListener('focus', function () {
    unloading = false;
    if (!downMode && !isPlannedRestart()) {
      fetchSyncStatus(false);
    }
  });
  window.addEventListener('offline', function () {
    recErr('Browser offline');
    showBanner('You are offline', 'warn', { showReload: false, kind: 'net' });
    startRecoveryPoll();
  });
  window.addEventListener('online', function () {
    unloading = false;
    markResume();
    showBanner('Back online — checking connection…', 'info', { showReload: false, kind: 'net' });
    runHealthCheck(false, false, true);
  });
  window.addEventListener('error', function (e) {
    if (!e) return;
    var msg = e.message || '';
    var fn = e.filename || '';
    if (isIgnorableScriptErr(msg, fn)) return;
    var loc = fn ? fn.split('/').pop().split('?')[0] + (e.lineno ? ':' + e.lineno : '') : '';
    recErr((loc ? loc + ' ' : '') + msg);
    if (isChunkLoadErr(msg)) {
      showBanner('App resource failed to load — tap Reload', 'err', { kind: 'script' });
      return;
    }
    var now = Date.now();
    errBurst.push(now);
    while (errBurst.length && now - errBurst[0] > 10000) errBurst.shift();
    if (errBurst.length >= 3) {
      errBurst.length = 0;
      var shortMsg = String(msg).replace(/\s+/g, ' ').slice(0, 72);
      showBanner('Script error: ' + shortMsg, 'err', { kind: 'script' });
    }
  });
  window.addEventListener('unhandledrejection', function (e) {
    var r = e && e.reason;
    var m = (r && (r.message || String(r))) || '';
    if (isAbortErr(r) || isIgnorableScriptErr(m, '')) return;
    recErr(m);
    if (isChunkLoadErr(m)) {
      showBanner('App resource failed to load — tap Reload', 'err', { kind: 'script' });
    }
  });
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible') {
      unloading = false;
      var away = lastHiddenAt ? Date.now() - lastHiddenAt : 0;
      lastHiddenAt = 0;
      if (away >= 1500) markResume();
      if (downMode || away >= 5000) {
        setTimeout(function () {
          if (!unloading) runHealthCheck(false, false, true);
        }, 300);
      }
      setTimeout(function () {
        if (!unloading) fetchSyncStatus(false);
      }, 600);
    } else {
      lastHiddenAt = Date.now();
    }
  });

  var isStandalone = false;
  try {
    isStandalone = !!(
      window.navigator.standalone ||
      (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches)
    );
  } catch (e) {}

  var ptrStartY = null;
  var ptrArmed = false;
  var tapCnt = 0;
  var tapTmr = null;

  function isAtScrollTop(target) {
    if ((window.scrollY || 0) > 0) return false;
    var el = target;
    while (el && el !== document.body && el !== document.documentElement) {
      if (typeof el.scrollTop === 'number' && el.scrollTop > 0) return false;
      el = el.parentElement;
    }
    return true;
  }

  function resetPtr() {
    ptrStartY = null;
    ptrArmed = false;
    if (ptrEl) ptrEl.style.transform = 'translate(-50%,-100%)';
  }

  document.addEventListener(
    'touchstart',
    function (e) {
      if (e.touches && e.touches.length === 3) {
        resetPtr();
        openPanel();
        return;
      }
      if (e.touches && e.touches.length !== 1) {
        resetPtr();
        return;
      }
      if (e.touches && e.touches.length === 1) {
        var y = e.touches[0].clientY;
        var tgt = e.target;
        var inInteractive = !!(
          tgt &&
          tgt.closest &&
          tgt.closest(
            'button,a,input,textarea,select,[contenteditable],[role="button"],[data-testid="mobile-title-bar"],#__agy_proj,#__agy_projpanel,#__agy_panel,#__agy_fab,#__agy_banner,#__agy_sync_modal'
          )
        );
        if (y < 60 && !inInteractive) {
          tapCnt++;
          clearTimeout(tapTmr);
          if (tapCnt >= 3) {
            tapCnt = 0;
            openPanel();
            return;
          }
          tapTmr = setTimeout(function () {
            tapCnt = 0;
          }, 600);
        }
        if (isStandalone && !inInteractive && y < 96 && isAtScrollTop(tgt)) {
          ptrStartY = y;
          ptrArmed = false;
        }
      }
    },
    { passive: true }
  );
  document.addEventListener(
    'touchmove',
    function (e) {
      if (ptrStartY === null) return;
      if (!e.touches || e.touches.length !== 1) {
        resetPtr();
        return;
      }
      var dy = e.touches[0].clientY - ptrStartY;
      if (dy > 20) {
        ensureUI();
        if (ptrEl) {
          var pull = Math.min(dy, 110);
          ptrArmed = dy >= 72;
          setBtnIconLabel(ptrEl, ptrArmed ? SVG_SYNC : SVG_ARROW_DOWN, ptrArmed ? '松开刷新' : '下拉刷新', false);
          ptrEl.style.transform = 'translate(-50%,' + Math.max(10, pull - 26) + 'px)';
        }
      } else {
        ptrArmed = false;
        if (ptrEl) ptrEl.style.transform = 'translate(-50%,-100%)';
      }
    },
    { passive: true }
  );
  document.addEventListener(
    'touchend',
    function () {
      if (ptrStartY === null) return;
      var shouldReload = ptrArmed;
      resetPtr();
      if (shouldReload) location.reload();
    },
    { passive: true }
  );
  document.addEventListener('touchcancel', resetPtr, { passive: true });

  window.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      if (syncModalEl && syncModalEl.style.display === 'flex') {
        e.preventDefault();
        if (typeof e.stopPropagation === 'function') e.stopPropagation();
        if (!takeoverBusy && !syncRefreshBusy) hideSyncModal();
        return;
      }
      if (panelEl && panelEl.style.display === 'flex') {
        e.preventDefault();
        if (typeof e.stopPropagation === 'function') e.stopPropagation();
        panelEl.style.display = 'none';
        return;
      }
      if (projPanel && projPanel.style.display === 'block') {
        e.preventDefault();
        if (typeof e.stopPropagation === 'function') e.stopPropagation();
        projPanelHide();
        return;
      }
    }
    if (e.altKey && e.shiftKey && (e.key === 'R' || e.key === 'r')) {
      e.preventDefault();
      openPanel();
    }
  });
  window.addEventListener('DOMContentLoaded', function () {
    ensureUI();
    setTimeout(function () {
      runHealthCheck(false);
    }, 1200);
    setTimeout(function () {
      fetchSyncStatus(true);
      if (!syncPollTmr) {
        syncPollTmr = setInterval(function () {
          fetchSyncStatus(false);
        }, 15000);
      }
    }, 1800);
    projInitObservers();
  });
  window.addEventListener('pageshow', function (e) {
    unloading = false;
    if (fabEl) fabEl.classList.remove('spin');
    markResume();
    if (e && e.persisted) {
      setTimeout(function () {
        if (!unloading) runHealthCheck(false, false, true);
      }, 300);
    }
  });

  // =========================================================================
  // 3. Project directory & Git branch pill (non-invasive mount with zero MutationObserver streaming churn)
  // =========================================================================

  var projEl = null;
  var projPanel = null;
  var projTmr = null;
  var projFailRetryTmr = null;
  var projFailMap = {};
  var projRetryCnt = 0;
  var projMap = null;
  var projLoading = false;
  var projCur = null;
  var projMiss = {};
  var projAnchorObs = null;
  var projObservedAnchor = null;
  var gitCache = {};
  var gitBusy = {};
  var BS = String.fromCharCode(92);
  var SPL = new RegExp('[/' + BS + BS + ']');

  function projId() {
    try {
      return new URLSearchParams(location.search).get('project') || '';
    } catch (e) {
      return '';
    }
  }

  function projParse() {
    var m = /^(.*) - (.+) - Antigravity CLI$/.exec(document.title || '');
    return m ? { t: m[1], p: m[2] } : null;
  }

  function projFindByName(nm) {
    if (!projMap || !nm) return null;
    var hit = null;
    var cnt = 0;
    for (var k in projMap) {
      if (projMap[k] && projMap[k].name === nm) {
        hit = projMap[k];
        cnt++;
        if (cnt > 1) return null;
      }
    }
    return cnt === 1 ? hit : null;
  }

  function projScheduleFailRetry(mk) {
    var cnt = projFailMap[mk] || 0;
    if (cnt >= 3) return;
    cnt++;
    projFailMap[mk] = cnt;
    var waitMs = cnt === 1 ? 5200 : cnt === 2 ? 10200 : 20200;
    clearTimeout(projFailRetryTmr);
    projFailRetryTmr = setTimeout(function () {
      projFailRetryTmr = null;
      projSched();
    }, waitMs);
  }

  function projLoad(missKey) {
    if (!rawFetch || projLoading || downMode) return;
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    // Defer fetching without locking 30s cooldown when CSRF token is not yet available
    if (!csrf) return;
    var mk = missKey || '__all';
    projLoading = true;
    rawFetch('/__agy_projects', { cache: 'no-store', headers: { 'x-codeium-csrf-token': csrf } })
      .then(function (r) {
        if ((r.status === 401 || r.status === 403) && !downMode && !isPlannedRestart()) {
          scheduleVerifyHealth(400);
        }
        return r.ok ? r.json() : null;
      })
      .then(function (d) {
        projLoading = false;
        if (d) {
          projFailMap = {};
          clearTimeout(projFailRetryTmr);
          projFailRetryTmr = null;
          projMap = d;
          projSched();
        } else {
          // Shorten cooldown to 5s on 403/non-200 and schedule bounded retry per target key so the project pill recovers automatically
          projMiss[mk] = Date.now() - 25000;
          projScheduleFailRetry(mk);
        }
      })
      .catch(function () {
        projLoading = false;
        projMiss[mk] = Date.now() - 25000;
        projScheduleFailRetry(mk);
      });
  }

  function projFetchGit(uri) {
    if (!uri || !rawFetch || downMode || gitBusy[uri]) return;
    var c = gitCache[uri];
    if (c && Date.now() - c.ts < 15000) return;
    var csrf = (window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '';
    if (!csrf) return;
    gitBusy[uri] = true;
    rawFetch('/exa.language_server_pb.LanguageServerService/GetRepoInfos', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-codeium-csrf-token': csrf },
      body: JSON.stringify({ repoUris: [uri] }),
    })
      .then(function (r) {
        return r.ok ? r.json() : null;
      })
      .then(function (d) {
        gitBusy[uri] = false;
        var repo = d && d.repos && d.repos[0];
        var br = '';
        var hc = '';
        var scm = '';
        if (repo) {
          scm = repo.scmType || '';
          var bs = repo.branches || [];
          for (var i = 0; i < bs.length; i++) {
            if (bs[i] && bs[i].isCurrentBranch) {
              br = bs[i].name || '';
              break;
            }
          }
          if (repo.headCommit) hc = String(repo.headCommit).slice(0, 7);
        }
        gitCache[uri] = { ts: Date.now(), branch: br, commit: hc, scm: scm };
        if (d) projSched();
      })
      .catch(function () {
        gitBusy[uri] = false;
        gitCache[uri] = { ts: Date.now(), branch: '', commit: '', scm: '' };
      });
  }

  function projInfoNow() {
    var t = projParse();
    var id = projId();
    var e = (projMap && id && projMap[id]) || null;
    // When URL explicitly specifies ?project=<id> and projMap is loaded without a match, do not fall back to stale document.title
    if (id && projMap && !e) return null;
    if (!e && t && t.p && !SPL.test(t.p)) e = projFindByName(t.p);
    var name = (e && e.name) || (t && t.p) || '';
    var path = (e && e.path) || (t && SPL.test(t.p) ? t.p : '');
    var uri = (e && e.uri) || '';
    if (!name && !path) return null;
    if (name === 'Standalone' && !path && !id) return null;
    if (path) {
      var ps = path.split(SPL).filter(Boolean);
      name = (e && e.name) || (ps.length ? ps[ps.length - 1] : path);
    }
    return { name: name, path: path, uri: uri };
  }

  function projFindAnchor() {
    var mBar = document.querySelector('[data-testid="mobile-title-bar"]');
    if (mBar) return mBar;
    var nav = document.querySelector('nav[aria-label="Breadcrumb"]');
    if (!nav) {
      var seg = document.querySelector('[data-testid="breadcrumb-segment"]');
      nav = (seg && seg.closest && seg.closest('nav')) || seg || null;
    }
    if (!nav) return null;
    var el = nav;
    var best = null;
    for (var i = 0; i < 6 && el; i++, el = el.parentElement) {
      var cls = typeof el.className === 'string' ? el.className : '';
      if (cls.indexOf('titlebar') !== -1) {
        best = el;
        break;
      }
      if (el.getBoundingClientRect().height <= 64) best = el;
    }
    if (
      best &&
      best.parentElement &&
      typeof best.parentElement.className === 'string' &&
      best.parentElement.className.indexOf('shrink-0') !== -1 &&
      best.parentElement.getBoundingClientRect().height <= 72
    ) {
      best = best.parentElement;
    }
    return best;
  }

  function projDetach() {
    if (projAnchorObs) {
      try {
        projAnchorObs.disconnect();
      } catch (e) {}
      projAnchorObs = null;
    }
    projObservedAnchor = null;
    projCur = null;
    if (projEl && projEl.parentNode) projEl.parentNode.removeChild(projEl);
  }

  function projPanelHide() {
    if (projPanel) projPanel.style.display = 'none';
  }

  function fallbackCopyText(val) {
    try {
      var ta = document.createElement('textarea');
      ta.value = val;
      ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand && document.execCommand('copy');
      ta.remove();
      return !!ok;
    } catch (e) {
      return false;
    }
  }

  function projCopyBtn(btn, val, orig) {
    clearTimeout(btn.__cpTmr);
    function finish(ok) {
      setBtnIconLabel(btn, ok ? SVG_CHECK : SVG_X, ok ? '已复制' : '失败', false);
      btn.__cpTmr = setTimeout(function () {
        setBtnIconLabel(btn, SVG_COPY, orig, false);
      }, 1500);
    }
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(
        function () {
          finish(true);
        },
        function () {
          finish(fallbackCopyText(val));
        }
      );
    } else {
      finish(fallbackCopyText(val));
    }
  }

  function projPanelToggle() {
    if (!projCur) return;
    if (projCur.uri) projFetchGit(projCur.uri);
    if (!projPanel) {
      projPanel = document.createElement('div');
      projPanel.id = '__agy_projpanel';
      projPanel.style.cssText =
        'position:fixed;z-index:2147483644;display:none;box-sizing:border-box;max-height:70dvh;overflow-y:auto;background:var(--card,#131317);color:var(--foreground,#fff);border:1px solid var(--border,rgba(255,255,255,.1));border-radius:12px;padding:12px;font:12.5px/1.5 "Google Sans Flex","Google Sans",system-ui,-apple-system,sans-serif;box-shadow:0 16px 36px rgba(0,0,0,.55)';
      projPanel.innerHTML =
        '<div class="pn" style="color:var(--foreground,#fff);font-weight:600"></div><div class="pp" style="margin:4px 0 6px;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:var(--secondary-foreground,#bcbdc6);user-select:text;-webkit-user-select:text"></div><div class="pg" style="margin:0 0 10px;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:#6ee7b7;user-select:text;-webkit-user-select:text;display:none"></div><div style="display:flex;gap:8px"><button type="button" class="pc" style="border:0;border-radius:8px;padding:5px 12px;background:var(--primary,#2f71e3);color:var(--primary-foreground,#fff);font-size:12px;font-weight:500;cursor:pointer">复制路径</button><button type="button" class="pb" style="border:1px solid var(--border,rgba(255,255,255,.1));border-radius:8px;padding:5px 12px;background:var(--secondary,rgba(255,255,255,.075));color:var(--foreground,#fff);font-size:12px;font-weight:500;cursor:pointer;display:none">复制分支</button></div>';
      setBtnIconLabel(projPanel.querySelector('.pc'), SVG_COPY, '复制路径', false);
      setBtnIconLabel(projPanel.querySelector('.pb'), SVG_COPY, '复制分支', false);
      projPanel.querySelector('.pc').onclick = function () {
        projCopyBtn(this, (projCur && (projCur.path || projCur.name)) || '', '复制路径');
      };
      projPanel.querySelector('.pb').onclick = function () {
        var g = projCur && projCur.uri && gitCache[projCur.uri];
        projCopyBtn(this, (g && g.branch) || '', '复制分支');
      };
      document.body.appendChild(projPanel);
    }
    if (projPanel.style.display === 'block') {
      projPanelHide();
      return;
    }
    var g = (projCur.uri && gitCache[projCur.uri]) || null;
    projPanel.querySelector('.pn').textContent = projCur.name;
    projPanel.querySelector('.pp').textContent = projCur.path || '(未登记本地路径)';
    var pg = projPanel.querySelector('.pg');
    var pb = projPanel.querySelector('.pb');
    if (g && g.branch) {
      pg.textContent = '';
      var gIco = document.createElement('span');
      gIco.style.cssText = 'display:inline-flex;align-items:center;vertical-align:-1px;margin-right:5px';
      gIco.innerHTML = SVG_GIT_BRANCH;
      pg.appendChild(gIco);
      var gTxt = document.createElement('span');
      gTxt.textContent = g.branch + (g.commit ? '  #' + g.commit : '');
      pg.appendChild(gTxt);
      pg.style.display = 'block';
      pb.style.display = 'inline-flex';
    } else {
      pg.style.display = 'none';
      pb.style.display = 'none';
    }
    var r = projEl ? projEl.getBoundingClientRect() : { left: 8, bottom: 48 };
    var vw = window.innerWidth || 375;
    var vh = window.innerHeight || 667;
    var pw = Math.min(520, Math.max(240, vw - 16));
    var panelTop = Math.round(r.bottom + 4);
    projPanel.style.width = pw + 'px';
    projPanel.style.left = Math.max(8, Math.min(vw - pw - 8, Math.round(r.left))) + 'px';
    projPanel.style.top = panelTop + 'px';
    projPanel.style.maxHeight = Math.max(140, vh - panelTop - 12) + 'px';
    projPanel.style.display = 'block';
  }

  document.addEventListener(
    'click',
    function (e) {
      if (
        projPanel &&
        projPanel.style.display === 'block' &&
        !projPanel.contains(e.target) &&
        !(projEl && projEl.contains(e.target))
      ) {
        projPanelHide();
      }
    },
    true
  );

  function projRender() {
    projTmr = null;
    var isConv = !!currentConversationId();
    var id = projId();
    if (!isConv) {
      projRetryCnt = 0;
      projDetach();
      projPanelHide();
      return;
    }
    var hasCsrf = !!(window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken);
    if (!projMap && hasCsrf && Date.now() - (projMiss.__all || 0) > 30000) {
      projMiss.__all = Date.now();
      projLoad('__all');
    } else if (id && projMap && !projMap[id] && hasCsrf && Date.now() - (projMiss[id] || 0) > 30000) {
      projMiss[id] = Date.now();
      projLoad(id);
    }
    var info = projInfoNow();
    var anchor = projFindAnchor();
    var curCid = currentConversationId();
    var curSteps = currentConversationStaleSteps(curCid);
    var curLocked = currentConversationLocked(curCid);
    if (!anchor || (!info && curSteps <= 0 && !curLocked)) {
      projDetach();
      projPanelHide();
      // React SPA title bar may render asynchronously after route changes; retry with bounded backoff (max 12 attempts)
      if (projRetryCnt < 12) {
        projRetryCnt++;
        projTmr = setTimeout(projRender, 300);
      }
      return;
    }
    projRetryCnt = 0;
    if (projCur && (!info || projCur.path !== info.path || projCur.name !== info.name)) {
      projPanelHide();
    }
    projCur = info || null;
    if (info && info.uri) projFetchGit(info.uri);
    if (!projEl) {
      projEl = document.createElement('div');
      projEl.id = '__agy_proj';
      projEl.style.cssText =
        'position:fixed;left:0;z-index:30;box-sizing:border-box;width:100%;height:22px;display:flex;flex-wrap:nowrap;align-items:center;gap:8px;padding:0 10px;font:11px/22px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--muted-foreground,#87888f);background:var(--background,#070708);opacity:.92;border-bottom:1px solid var(--border,rgba(255,255,255,.06));cursor:pointer;overflow:hidden;white-space:nowrap;-webkit-tap-highlight-color:transparent';
      projEl.addEventListener('click', projPanelToggle);
    }
    projEl.style.cursor = info ? 'pointer' : 'default';
    function syncProjRect(a) {
      if (!projEl || !a) return;
      var rNow = a.getBoundingClientRect();
      var tNow = Math.round(rNow.bottom) + 'px';
      var lNow = Math.max(0, Math.round(rNow.left || 0)) + 'px';
      var wNow = rNow.width > 0 ? Math.round(rNow.width) + 'px' : '100%';
      if (projEl.style.top !== tNow) projEl.style.top = tNow;
      if (projEl.style.left !== lNow) projEl.style.left = lNow;
      if (projEl.style.width !== wNow) projEl.style.width = wNow;
    }
    // Always mount in an isolated document.body layer (never insertBefore inside React-managed containers to avoid reconciliation crashes)
    if (typeof ResizeObserver !== 'undefined' && anchor !== projObservedAnchor) {
      if (projAnchorObs) {
        try {
          projAnchorObs.disconnect();
        } catch (e) {}
      }
      projObservedAnchor = anchor;
      try {
        projAnchorObs = new ResizeObserver(function () {
          syncProjRect(projObservedAnchor);
        });
        projAnchorObs.observe(anchor);
      } catch (e) {
        projAnchorObs = null;
      }
    }
    syncProjRect(anchor);
    if (projEl.parentNode !== document.body && document.body) {
      document.body.appendChild(projEl);
    }
    var full = info ? info.path || info.name : '';
    var g = (info && info.uri && gitCache[info.uri]) || null;
    var brTxt = g && g.branch ? g.branch + (g.commit ? ' #' + g.commit : '') : '';
    var key = full + '|' + brTxt;
    if (projEl.getAttribute('data-txt') !== key) {
      projEl.setAttribute('data-txt', key);
      projEl.textContent = '';
      var sP = document.createElement('span');
      sP.style.cssText =
        'display:inline-flex;align-items:center;gap:5px;overflow:hidden;min-width:0;flex:1 1 auto';
      if (full) {
        var ico = document.createElement('span');
        ico.style.cssText = 'display:inline-flex;align-items:center;flex:none;opacity:.75';
        ico.innerHTML =
          '<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>';
        sP.appendChild(ico);
        var txtP = document.createElement('span');
        txtP.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0';
        txtP.textContent = full;
        sP.appendChild(txtP);
      }
      projEl.appendChild(sP);
      if (brTxt) {
        var sG = document.createElement('span');
        sG.style.cssText =
          'display:inline-flex;align-items:center;gap:4px;color:#6ee7b7;flex:0 1 auto;min-width:0;max-width:42vw;overflow:hidden;white-space:nowrap';
        var bIco = document.createElement('span');
        bIco.style.cssText = 'display:inline-flex;align-items:center;flex:none;opacity:.85';
        bIco.innerHTML = SVG_GIT_BRANCH;
        sG.appendChild(bIco);
        var bTxt = document.createElement('span');
        bTxt.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0';
        bTxt.textContent = brTxt;
        sG.appendChild(bTxt);
        projEl.appendChild(sG);
      }
      projEl.title = full ? full + (brTxt ? '  |  ' + brTxt : '') : '';
    }
    updateProjSyncBtn();
  }

  var lastSyncRouteCid = '';
  function syncOnRouteChange() {
    var curCid = currentConversationId();
    if (curCid !== lastSyncRouteCid) {
      lastSyncRouteCid = curCid;
      updateSyncIndicators();
      updateStaleRowBadges();
      fetchSyncStatus(true);
      if (typeof onRoutePresenceRefresh === 'function') {
        try {
          onRoutePresenceRefresh();
        } catch (e) {}
      }
    }
  }

  function projSched() {
    projRetryCnt = 0;
    if (!projTmr) projTmr = setTimeout(projRender, 250);
    syncOnRouteChange();
  }

  // Observe only <title> and SPA route changes to avoid full-tree characterData reflow overhead during AI streaming
  function projInitObservers() {
    try {
      if (typeof MutationObserver !== 'undefined') {
        var attachTitleObs = function (tEl) {
          new MutationObserver(projSched).observe(tEl, {
            childList: true,
            characterData: true,
            subtree: true,
          });
        };
        var titleEl = document.querySelector('title');
        if (titleEl) {
          attachTitleObs(titleEl);
        } else if (document.head) {
          var headObs = new MutationObserver(function () {
            var tNow = document.querySelector('title');
            if (tNow) {
              headObs.disconnect();
              attachTitleObs(tNow);
              projSched();
            }
          });
          headObs.observe(document.head, { childList: true });
        }
      }
    } catch (e) {}
    try {
      if (typeof history !== 'undefined') {
        ['pushState', 'replaceState'].forEach(function (fnName) {
          var orig = history[fnName];
          if (typeof orig === 'function') {
            history[fnName] = function () {
              var ret = orig.apply(this, arguments);
              projSched();
              return ret;
            };
          }
        });
      }
    } catch (e) {}
    window.addEventListener('popstate', projSched);
    projSched();
  }

  window.addEventListener('resize', projSched);

  // =========================================================================
  // 4. PWA Web Push notifications (iPhone/desktop lock-screen alerts)
  // =========================================================================
  (function initWebPushUI() {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;

    var pushHintEl = null;
    var pushToggleBtn = null;
    var pushTestBtn = null;
    var pushBusy = false;
    var pushBusyAction = '';
    var pushSubscribed = false;
    var pushEnabledServer = false;
    var pushSuppressWhenVisible = false;
    var pushVapidKey = '';
    var pushSubCount = 0;
    var pushFetch = typeof rawFetch === 'function' ? rawFetch : window.fetch.bind(window);

    function isIOSDevice() {
      try {
        var ua = navigator.userAgent || '';
        return /iPad|iPhone|iPod/i.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
      } catch (e) {
        return false;
      }
    }

    function isStandalonePWA() {
      try {
        if (window.navigator && window.navigator.standalone === true) return true;
        if (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) return true;
      } catch (e) {}
      return false;
    }

    function sanitizeSameOriginPath(raw) {
      if (typeof raw !== 'string') return '';
      if (raw.length === 0 || raw.charAt(0) !== '/') return '';
      if (raw.indexOf('//') === 0 || raw.indexOf('/\\') === 0) return '';
      if (/[\x00-\x1f\x7f]/.test(raw)) return '';
      try {
        var u = new URL(raw, location.origin);
        if (u.origin !== location.origin) return '';
        if (u.pathname.indexOf('/') !== 0 || u.pathname.indexOf('//') === 0) return '';
        return u.pathname + u.search + u.hash;
      } catch (e) {
        return '';
      }
    }

    function urlBase64ToUint8Array(base64String) {
      var pad = '='.repeat((4 - (base64String.length % 4)) % 4);
      var b64 = (base64String + pad).replace(/-/g, '+').replace(/_/g, '/');
      var raw = atob(b64);
      var out = new Uint8Array(raw.length);
      for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
      return out;
    }

    function arrayBufferToBase64URL(buf) {
      if (!buf) return '';
      var bytes = new Uint8Array(buf);
      var bin = '';
      for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function subscriptionMatchesVapidKey(sub, expectedKey) {
      if (!sub || !expectedKey) return false;
      try {
        var opts = sub.options;
        if (!opts || !opts.applicationServerKey) return true;
        var curKey = arrayBufferToBase64URL(opts.applicationServerKey);
        return !curKey || curKey === expectedKey;
      } catch (e) {
        return true;
      }
    }

    function getSubKeys(sub) {
      if (!sub) return null;
      var jsonSub = typeof sub.toJSON === 'function' ? sub.toJSON() : null;
      var endpoint = (jsonSub && jsonSub.endpoint) || sub.endpoint || '';
      var p256dh = (jsonSub && jsonSub.keys && jsonSub.keys.p256dh) || '';
      var auth = (jsonSub && jsonSub.keys && jsonSub.keys.auth) || '';
      if ((!p256dh || !auth) && typeof sub.getKey === 'function') {
        try {
          if (!p256dh) p256dh = arrayBufferToBase64URL(sub.getKey('p256dh'));
          if (!auth) auth = arrayBufferToBase64URL(sub.getKey('auth'));
        } catch (e) {}
      }
      if (!endpoint || !p256dh || !auth) return null;
      return { endpoint: endpoint, keys: { p256dh: p256dh, auth: auth } };
    }

    function getCSRFToken() {
      try {
        return String((window.__APP_CONFIG__ && window.__APP_CONFIG__.csrfToken) || '').trim();
      } catch (e) {
        return '';
      }
    }

    function postJSON(url, bodyObj, keepalive) {
      var headers = { 'Content-Type': 'application/json' };
      var csrf = getCSRFToken();
      if (csrf) headers['X-Codeium-Csrf-Token'] = csrf;
      var init = {
        method: 'POST',
        credentials: 'same-origin',
        headers: headers,
        body: JSON.stringify(bodyObj || {}),
      };
      if (keepalive) init.keepalive = true;
      return pushFetch(url, init).then(function (r) {
        return r.json().catch(function () {
          return { ok: false, error: 'HTTP ' + r.status };
        }).then(function (data) {
          return { status: r.status, data: data };
        });
      });
    }

    function renderPushUI(overrideMsg) {
      if (!pushHintEl || !pushToggleBtn || !pushTestBtn) return;
      var hasSW = 'serviceWorker' in navigator;
      var hasPush = 'PushManager' in window && typeof Notification !== 'undefined';
      var isSecure = window.isSecureContext === true;

      if (!isSecure) {
        pushHintEl.textContent = overrideMsg || '需要 HTTPS 环境才支持推送';
        pushToggleBtn.classList.remove('is-on', 'is-loading');
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', '开启通知', false);
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
        pushToggleBtn.disabled = true;
        pushTestBtn.disabled = true;
        return;
      }
      if (isIOSDevice() && !isStandalonePWA()) {
        pushHintEl.textContent = overrideMsg || 'iPhone 请先在 Safari 点分享→添加到主屏幕';
        pushToggleBtn.classList.remove('is-on', 'is-loading');
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', '开启通知', false);
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
        pushToggleBtn.disabled = true;
        pushTestBtn.disabled = true;
        return;
      }
      if (!hasSW || !hasPush) {
        pushHintEl.textContent = overrideMsg || '当前浏览器不支持 Web Push';
        pushToggleBtn.classList.remove('is-on', 'is-loading');
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', '开启通知', false);
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
        pushToggleBtn.disabled = true;
        pushTestBtn.disabled = true;
        return;
      }
      if (!pushEnabledServer) {
        pushHintEl.textContent = overrideMsg || '服务端未启用推送';
        pushToggleBtn.classList.remove('is-on', 'is-loading');
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', '开启通知', false);
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
        pushToggleBtn.disabled = true;
        pushTestBtn.disabled = true;
        return;
      }
      if (Notification.permission === 'denied') {
        pushHintEl.textContent = overrideMsg || '通知权限已被拒绝，请在系统设置中开启';
        pushToggleBtn.classList.remove('is-on', 'is-loading');
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', '开启通知', false);
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
        pushToggleBtn.disabled = true;
        pushTestBtn.disabled = true;
        return;
      }

      var toggleLoading = !!(pushBusy && (pushBusyAction === 'enable' || pushBusyAction === 'disable'));
      var testLoading = !!(pushBusy && pushBusyAction === 'test');
      pushToggleBtn.disabled = pushBusy;
      pushTestBtn.disabled = pushBusy || !pushSubscribed;
      if (toggleLoading) {
        pushToggleBtn.classList.add('is-loading');
        setBtnIconLabel(pushToggleBtn, SVG_LOADER, pushBusyAction === 'disable' ? '关闭中…' : '开启中…', true);
      } else {
        pushToggleBtn.classList.remove('is-loading');
        setBtnIconLabel(pushToggleBtn, '', pushSubscribed ? '关闭通知' : '开启通知', false);
      }
      if (testLoading) {
        pushTestBtn.classList.add('is-loading');
        setBtnIconLabel(pushTestBtn, SVG_LOADER, '发送中…', true);
      } else {
        pushTestBtn.classList.remove('is-loading');
        setBtnIconLabel(pushTestBtn, '', '测试推送', false);
      }
      if (pushSubscribed) {
        pushToggleBtn.classList.add('is-on');
        pushHintEl.textContent = overrideMsg || ('已开启 · ' + Math.max(1, pushSubCount) + ' 台设备');
      } else {
        pushToggleBtn.classList.remove('is-on');
        pushHintEl.textContent = overrideMsg || '锁屏后接收任务完成/审批提醒';
      }
    }

    function ensureSWRegistration() {
      return navigator.serviceWorker.register('/__agy_sw.js', { scope: '/' }).then(function () {
        return navigator.serviceWorker.ready;
      });
    }

    function refreshPushState(autoSyncIfSubscribed) {
      if (!window.isSecureContext) {
        renderPushUI();
        return Promise.resolve();
      }
      return pushFetch('/__agy_push/status', { credentials: 'same-origin' })
        .then(function (r) {
          return r.json();
        })
        .then(function (st) {
          pushEnabledServer = !!(st && st.enabled);
          pushVapidKey = (st && st.vapid_public_key) || '';
          pushSubCount = (st && st.subscription_count) || 0;
          pushSuppressWhenVisible = !!(st && st.suppress_when_visible);
          if (!pushEnabledServer || !('serviceWorker' in navigator) || !('PushManager' in window)) {
            pushSubscribed = false;
            renderPushUI();
            return;
          }
          return navigator.serviceWorker.getRegistration('/').then(function (reg) {
            if (!reg || !reg.pushManager) {
              pushSubscribed = false;
              renderPushUI();
              return;
            }
            if (typeof reg.update === 'function') {
              try {
                reg.update().catch(function () {});
              } catch (e) {}
            }
            return reg.pushManager.getSubscription().then(function (sub) {
              if (!sub) {
                pushSubscribed = false;
                renderPushUI();
                return;
              }
              if (!subscriptionMatchesVapidKey(sub, pushVapidKey)) {
                // Server VAPID key rotated: unsubscribe stale browser subscription so user can cleanly re-subscribe.
                var staleEp = sub.endpoint || '';
                return sub
                  .unsubscribe()
                  .catch(function () {})
                  .then(function () {
                    if (staleEp) return postJSON('/__agy_push/unsubscribe', { endpoint: staleEp }).catch(function () {});
                  })
                  .then(function () {
                    pushSubscribed = false;
                    renderPushUI('推送密钥已更新，请重新开启');
                  });
              }
              var payload = getSubKeys(sub);
              if (!payload) {
                pushSubscribed = false;
                renderPushUI();
                return;
              }
              if (autoSyncIfSubscribed) {
                return postJSON('/__agy_push/subscribe', payload).then(function (res) {
                  pushSubscribed = !!(res && res.data && res.data.ok);
                  if (res && res.data && typeof res.data.subscription_count === 'number') {
                    pushSubCount = res.data.subscription_count;
                  }
                  renderPushUI();
                  if (pushSubscribed && document.visibilityState === 'visible') {
                    reportPresence(true);
                  }
                });
              }
              return postJSON('/__agy_push/status', { endpoint: payload.endpoint }).then(function (res) {
                pushSubscribed = !!(res && res.data && res.data.subscribed);
                if (res && res.data && typeof res.data.subscription_count === 'number') {
                  pushSubCount = res.data.subscription_count;
                }
                renderPushUI();
                if (pushSubscribed && document.visibilityState === 'visible') {
                  reportPresence(true);
                }
              });
            });
          });
        })
        .catch(function () {
          renderPushUI();
        });
    }

    function enablePush() {
      if (pushBusy) return;
      pushBusy = true;
      pushBusyAction = 'enable';
      renderPushUI('请求通知权限…');
      // Call Notification.requestPermission() synchronously inside the click handler so iOS Safari preserves user gesture.
      var permPromise;
      try {
        permPromise =
          Notification.permission === 'granted'
            ? Promise.resolve('granted')
            : Promise.resolve(Notification.requestPermission());
      } catch (syncErr) {
        pushBusy = false;
        pushBusyAction = '';
        renderPushUI((syncErr && syncErr.message) || '请求通知权限失败');
        return;
      }

      permPromise
        .then(function (perm) {
          if (perm !== 'granted') {
            throw new Error(perm === 'denied' ? '通知权限被拒绝' : '未授予通知权限');
          }
          renderPushUI('正在注册推送通道…');
          return pushFetch('/__agy_push/status', { credentials: 'same-origin' })
            .then(function (r) {
              return r.json();
            })
            .then(function (st) {
              if (!st || !st.enabled || !st.vapid_public_key) {
                throw new Error('服务端未启用 Web Push');
              }
              pushEnabledServer = true;
              pushVapidKey = st.vapid_public_key;
              pushSuppressWhenVisible = !!st.suppress_when_visible;
              return ensureSWRegistration();
            });
        })
        .then(function (reg) {
          return reg.pushManager.getSubscription().then(function (existing) {
            if (existing) {
              if (subscriptionMatchesVapidKey(existing, pushVapidKey)) {
                return existing;
              }
              return existing
                .unsubscribe()
                .catch(function () {})
                .then(function () {
                  return reg.pushManager.subscribe({
                    userVisibleOnly: true,
                    applicationServerKey: urlBase64ToUint8Array(pushVapidKey),
                  });
                });
            }
            return reg.pushManager.subscribe({
              userVisibleOnly: true,
              applicationServerKey: urlBase64ToUint8Array(pushVapidKey),
            });
          });
        })
        .then(function (sub) {
          var payload = getSubKeys(sub);
          if (!payload) throw new Error('无法读取浏览器推送密钥');
          return postJSON('/__agy_push/subscribe', payload);
        })
        .then(function (res) {
          if (!res || !res.data || !res.data.ok) {
            throw new Error((res && res.data && res.data.error) || '订阅保存失败');
          }
          pushSubscribed = true;
          if (typeof res.data.subscription_count === 'number') pushSubCount = res.data.subscription_count;
          pushBusy = false;
          pushBusyAction = '';
          renderPushUI('已开启 · 可点右侧测试');
          if (document.visibilityState === 'visible') {
            reportPresence(true);
          }
        })
        .catch(function (err) {
          pushBusy = false;
          pushBusyAction = '';
          renderPushUI((err && err.message) || '开启失败');
        });
    }

    function disablePush() {
      if (pushBusy) return;
      pushBusy = true;
      pushBusyAction = 'disable';
      renderPushUI('正在关闭…');
      navigator.serviceWorker
        .getRegistration('/')
        .then(function (reg) {
          if (!reg || !reg.pushManager) return null;
          return reg.pushManager.getSubscription();
        })
        .then(function (sub) {
          if (!sub) return;
          var ep = sub.endpoint || '';
          return sub
            .unsubscribe()
            .catch(function () {})
            .then(function () {
              if (ep) return postJSON('/__agy_push/unsubscribe', { endpoint: ep });
            });
        })
        .then(function (res) {
          pushSubscribed = false;
          if (res && res.data && typeof res.data.subscription_count === 'number') {
            pushSubCount = res.data.subscription_count;
          }
          pushBusy = false;
          pushBusyAction = '';
          renderPushUI('已关闭本设备推送');
        })
        .catch(function () {
          pushBusy = false;
          pushBusyAction = '';
          renderPushUI('关闭失败，请重试');
        });
    }

    function sendTestPush() {
      if (pushBusy || !pushSubscribed) return;
      pushBusy = true;
      pushBusyAction = 'test';
      renderPushUI('正在发送测试通知…');
      postJSON('/__agy_push/test', {})
        .then(function (res) {
          pushBusy = false;
          pushBusyAction = '';
          if (res && res.data && res.data.ok) {
            renderPushUI('已发送(' + (res.data.sent || 1) + ')，请查看系统通知');
          } else {
            var msg = (res && res.data && res.data.errors && res.data.errors[0]) || (res && res.data && res.data.error) || '推送失败';
            renderPushUI('失败: ' + msg);
          }
        })
        .catch(function () {
          pushBusy = false;
          pushBusyAction = '';
          renderPushUI('网络异常，测试推送失败');
        });
    }

    function reportPresence(visible) {
      if (!pushSubscribed || !pushSuppressWhenVisible) return;
      if (downMode || (visible && unloading) || (typeof isPlannedRestart === 'function' && isPlannedRestart())) return;
      var cid = typeof currentConversationId === 'function' ? currentConversationId() : '';
      try {
        postJSON('/__agy_push/presence', { cid: cid, visible: !!visible }, !visible).catch(function () {});
      } catch (e) {}
    }

    function bindPushUI() {
      var panel = document.getElementById('__agy_panel');
      if (!panel) return false;
      pushHintEl = panel.querySelector('.p-push-hint');
      pushToggleBtn = panel.querySelector('.p-push-toggle');
      pushTestBtn = panel.querySelector('.p-push-test');
      if (!pushHintEl || !pushToggleBtn || !pushTestBtn) return false;
      pushToggleBtn.onclick = function () {
        if (pushSubscribed) disablePush();
        else enablePush();
      };
      pushTestBtn.onclick = function () {
        sendTestPush();
      };
      refreshPushState(true);
      return true;
    }

    onPanelOpenPushRefresh = function () {
      if (!pushToggleBtn || !pushHintEl) {
        bindPushUI();
      } else {
        refreshPushState(false);
      }
    };

    onRoutePresenceRefresh = function () {
      if (document.visibilityState === 'visible') {
        reportPresence(true);
      }
    };

    function startPushModule() {
      if (!bindPushUI()) {
        setTimeout(bindPushUI, 150);
        setTimeout(bindPushUI, 1000);
      }
      document.addEventListener('visibilitychange', function () {
        reportPresence(document.visibilityState === 'visible');
      });
      setInterval(function () {
        if (document.visibilityState === 'visible') {
          reportPresence(true);
        }
      }, 20000);
      var lastHandledNavReqId = '';
      var swNavChannel = null;

      function sendNavAck(reqId, sourcePort) {
        if (!reqId) return;
        var ack = { type: '__agy_open_url_ack', reqId: reqId };
        try {
          if (sourcePort && typeof sourcePort.postMessage === 'function') {
            sourcePort.postMessage(ack);
          } else if (
            'serviceWorker' in navigator &&
            navigator.serviceWorker &&
            navigator.serviceWorker.controller &&
            typeof navigator.serviceWorker.controller.postMessage === 'function'
          ) {
            navigator.serviceWorker.controller.postMessage(ack);
          }
        } catch (e) {}
        if (swNavChannel) {
          try {
            swNavChannel.postMessage(ack);
          } catch (e2) {}
        }
      }

      function extractCascadeIds(rawUrl) {
        try {
          var u = new URL(rawUrl, location.origin);
          if (u.origin !== location.origin) return [];
          var m = /^\/(?:c|chat)\/([^/]+)/.exec(u.pathname);
          if (m && m[1]) {
            var dec = m[1];
            try {
              dec = decodeURIComponent(m[1]);
            } catch (e) {}
            var parts = dec.split('+');
            var ids = [];
            for (var i = 0; i < parts.length; i++) {
              if (parts[i] && /^[A-Za-z0-9._-]+$/.test(parts[i])) ids.push(parts[i]);
            }
            if (ids.length > 0) return ids;
          }
          var q = String(u.searchParams.get('conversationId') || '').trim();
          if (q && /^[A-Za-z0-9._-]+$/.test(q)) return [q];
          return [];
        } catch (e) {
          return [];
        }
      }

      function isCurrentlyInSession(targetPath, explicitCid) {
        var targetCid =
          (typeof explicitCid === 'string' && /^[A-Za-z0-9._-]+$/.test(explicitCid) && explicitCid) ||
          (extractCascadeIds(targetPath)[0] || '');
        if (!targetCid) return false;
        var curIds = extractCascadeIds(location.href);
        for (var i = 0; i < curIds.length; i++) {
          if (curIds[i] === targetCid) return true;
        }
        return false;
      }

      function showSameSessionToast(noteTitle, kind) {
        var suffix = typeof noteTitle === 'string' && noteTitle.trim() ? ' · ' + noteTitle.trim() : '';
        var msg = '已在当前会话' + suffix;
        var cls = kind === 'complete' ? 'ok' : kind === 'waiting' ? 'warn' : kind === 'error' ? 'err' : 'info';
        var autoMs = kind === 'waiting' || kind === 'error' ? 5000 : 3200;
        if (typeof showBanner === 'function') {
          showBanner(msg, cls, {
            showReload: false,
            kind: 'push',
            autoHideMs: autoMs,
          });
        }
      }

      function showInAppPushNotice(d, safePath) {
        var kind = typeof d.kind === 'string' ? d.kind : '';
        var title = typeof d.title === 'string' ? d.title.trim() : '';
        var body = typeof d.body === 'string' ? d.body.trim() : '';
        var inSame = !!(d.sameSession || isCurrentlyInSession(safePath, d.cid));
        if (inSame) {
          showSameSessionToast(title || body, kind);
          return;
        }
        var cls = kind === 'complete' ? 'ok' : kind === 'waiting' ? 'warn' : kind === 'error' ? 'err' : 'info';
        var msg = title && body ? title + ' · ' + body : title || body || '其他会话有新状态';
        var canJump = !!(safePath && safePath !== '/');
        var jump = function () {
          hideBanner();
          try {
            var curFull = location.pathname + location.search + location.hash;
            if (curFull !== safePath) location.assign(safePath);
          } catch (e) {}
        };
        if (typeof showBanner === 'function') {
          showBanner(msg, cls, {
            showReload: canJump,
            btnText: '查看',
            onAction: canJump ? jump : null,
            onMsgClick: canJump ? jump : null,
            kind: 'push',
            autoHideMs: kind === 'waiting' || kind === 'error' ? 8000 : 5000,
          });
        }
      }

      function handleOpenUrlMessage(d, fromBroadcast, sourcePort) {
        if (!d || (d.type !== '__agy_open_url' && d.type !== '__agy_same_session' && d.type !== '__agy_inapp_notice')) {
          return;
        }
        if (fromBroadcast && d.onlyVisible) {
          var isVis =
            (typeof document !== 'undefined' && document.visibilityState === 'visible') ||
            (typeof document !== 'undefined' && typeof document.hasFocus === 'function' && document.hasFocus());
          if (!isVis) return;
        }
        var safePath = typeof d.url === 'string' ? sanitizeSameOriginPath(d.url) : '';
        if (!safePath && d.type === '__agy_open_url') return;
        var reqId = typeof d.reqId === 'string' ? d.reqId : '';
        if (reqId && reqId === lastHandledNavReqId) {
          sendNavAck(reqId, sourcePort);
          return;
        }
        if (reqId) lastHandledNavReqId = reqId;
        sendNavAck(reqId, sourcePort);

        if (d.type === '__agy_inapp_notice') {
          showInAppPushNotice(d, safePath);
          return;
        }
        if (d.type === '__agy_same_session' || isCurrentlyInSession(safePath, d.cid)) {
          showSameSessionToast(d.title, d.kind);
          return;
        }
        try {
          var curFull = location.pathname + location.search + location.hash;
          if (curFull !== safePath) location.assign(safePath);
        } catch (e) {}
      }

      if ('serviceWorker' in navigator && typeof navigator.serviceWorker.addEventListener === 'function') {
        navigator.serviceWorker.addEventListener('message', function (ev) {
          handleOpenUrlMessage(ev && ev.data, false, ev && ev.source);
        });
      }
      if (typeof BroadcastChannel !== 'undefined') {
        try {
          swNavChannel = new BroadcastChannel('__agy_sw_nav');
          swNavChannel.onmessage = function (ev) {
            handleOpenUrlMessage(ev && ev.data, true, null);
          };
        } catch (e) {
          swNavChannel = null;
        }
      }
    }

    if (document.readyState === 'loading') {
      window.addEventListener('DOMContentLoaded', startPushModule);
    } else {
      startPushModule();
    }
  })();

  // =========================================================================
  // 5. Automatic Screen Wake Lock (prevent mobile/PWA auto screen sleep)
  // =========================================================================
  (function initAutoWakeLock() {
    if (
      typeof window === 'undefined' ||
      typeof document === 'undefined' ||
      typeof navigator === 'undefined' ||
      !navigator.wakeLock ||
      typeof navigator.wakeLock.request !== 'function'
    ) {
      return;
    }

    var sentinel = null;
    var requesting = false;
    var lastFailAt = 0;
    var pageHidden = false;
    var policyDenied = false;

    function detachInteractionListeners() {
      window.removeEventListener('click', onUserGestureWakeLock);
      window.removeEventListener('keydown', onUserGestureWakeLock);
    }

    function onUserGestureWakeLock() {
      acquireWakeLock(true);
    }

    function acquireWakeLock(fromGesture) {
      if (sentinel || requesting || policyDenied) return;
      if (pageHidden || document.visibilityState !== 'visible') return;
      if (window.isSecureContext === false) return;
      if (!fromGesture && lastFailAt && Date.now() - lastFailAt < 2000) return;
      requesting = true;
      try {
        Promise.resolve(navigator.wakeLock.request('screen'))
          .then(function (lock) {
            requesting = false;
            if (!lock) return;
            if (pageHidden || document.visibilityState !== 'visible') {
              try {
                if (typeof lock.release === 'function') lock.release().catch(function () {});
              } catch (e) {}
              return;
            }
            sentinel = lock;
            lastFailAt = 0;
            if (typeof lock.addEventListener === 'function') {
              lock.addEventListener('release', function () {
                if (sentinel === lock) sentinel = null;
              });
            }
          })
          .catch(function (err) {
            requesting = false;
            lastFailAt = Date.now();
            // Only treat NotAllowedError as permanent policy denial when it occurred inside an
            // explicit user gesture; initial load rejections without a gesture keep the gesture
            // listeners attached so the first tap/keypress can still acquire the wake lock.
            if (fromGesture && err && err.name === 'NotAllowedError') {
              policyDenied = true;
              detachInteractionListeners();
            }
          });
      } catch (e) {
        requesting = false;
        lastFailAt = Date.now();
      }
    }

    function releaseWakeLock() {
      var cur = sentinel;
      sentinel = null;
      if (cur && typeof cur.release === 'function') {
        try {
          cur.release().catch(function () {});
        } catch (e) {}
      }
    }

    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') {
        pageHidden = false;
        lastFailAt = 0;
        acquireWakeLock(false);
      } else {
        pageHidden = true;
        releaseWakeLock();
      }
    });
    window.addEventListener('pageshow', function () {
      pageHidden = false;
      lastFailAt = 0;
      acquireWakeLock(false);
    });
    window.addEventListener('pagehide', function () {
      pageHidden = true;
      releaseWakeLock();
    });
    // Fallback retry on user activation in case initial load request was deferred by browser policy.
    // Use click + keydown (not touch pointerdown, which is not a transient user activation per WHATWG HTML).
    window.addEventListener('click', onUserGestureWakeLock, { passive: true });
    window.addEventListener('keydown', onUserGestureWakeLock, { passive: true });

    acquireWakeLock(false);
  })();
})();
