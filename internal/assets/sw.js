/* Antigravity Hub lightweight PWA Service Worker (Web Push only; never intercepts fetch). */
self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

function sanitizeSameOriginPath(raw) {
  if (typeof raw !== 'string') return '/';
  if (raw.length === 0 || raw.charAt(0) !== '/') return '/';
  if (raw.indexOf('//') === 0 || raw.indexOf('/\\') === 0) return '/';
  if (/[\x00-\x1f\x7f]/.test(raw)) return '/';
  try {
    var u = new URL(raw, self.location.origin);
    if (u.origin !== self.location.origin) return '/';
    // Re-check post-normalization pathname so dot-segment collapses like "/.//evil.com" cannot yield "//evil.com".
    if (u.pathname.indexOf('/') !== 0 || u.pathname.indexOf('//') === 0) return '/';
    return u.pathname + u.search + u.hash;
  } catch (e) {
    return '/';
  }
}

function isSafeCascadeID(id) {
  return typeof id === 'string' && id.length > 0 && id.length <= 128 && id !== '.' && id !== '..' && /^[A-Za-z0-9._-]+$/.test(id);
}

function isSameRoute(urlStr, targetObj) {
  try {
    var u = new URL(urlStr, self.location.origin);
    if (u.origin !== self.location.origin) return false;
    return u.pathname + u.search + u.hash === targetObj.pathname + targetObj.search + targetObj.hash;
  } catch (e) {
    return false;
  }
}

function resolveNotificationTarget(obj) {
  if (!obj || typeof obj !== 'object') return '/';
  var raw =
    (typeof obj.url === 'string' && obj.url) ||
    (typeof obj.path === 'string' && obj.path) ||
    (isSafeCascadeID(obj.cascadeId) ? '/c/' + obj.cascadeId : '') ||
    (isSafeCascadeID(obj.cid) ? '/c/' + obj.cid : '') ||
    '/';
  return sanitizeSameOriginPath(raw);
}

var pendingNavAcks = Object.create(null);
var navReqSeq = 0;
var navChannel = null;

function resolveNavAck(reqId) {
  if (!reqId) return;
  var cb = pendingNavAcks[reqId];
  if (typeof cb === 'function') {
    delete pendingNavAcks[reqId];
    try {
      cb();
    } catch (e) {}
  }
}

if (typeof BroadcastChannel !== 'undefined') {
  try {
    navChannel = new BroadcastChannel('__agy_sw_nav');
    navChannel.onmessage = function (ev) {
      var d = ev && ev.data;
      if (d && d.type === '__agy_open_url_ack' && typeof d.reqId === 'string') {
        resolveNavAck(d.reqId);
      }
    };
  } catch (e) {
    navChannel = null;
  }
}

self.addEventListener('message', function (event) {
  var d = event && event.data;
  if (d && d.type === '__agy_open_url_ack' && typeof d.reqId === 'string') {
    resolveNavAck(d.reqId);
  }
});

function deliverClientNavMessage(client, targetPath) {
  var reqId = 'nav-' + Date.now() + '-' + (++navReqSeq);
  return new Promise(function (resolve) {
    var settled = false;
    var retryTmr1 = null;
    var retryTmr2 = null;
    var timeoutTmr = null;

    function finish(acked) {
      if (settled) return;
      settled = true;
      delete pendingNavAcks[reqId];
      clearTimeout(retryTmr1);
      clearTimeout(retryTmr2);
      clearTimeout(timeoutTmr);
      resolve(acked);
    }

    function dispatchOnce(includeBroadcast) {
      if (settled) return;
      var msg = { type: '__agy_open_url', url: targetPath, reqId: reqId };
      try {
        if (client && typeof client.postMessage === 'function') {
          client.postMessage(msg);
        }
      } catch (e) {}
      if (includeBroadcast && navChannel) {
        try {
          navChannel.postMessage({
            type: '__agy_open_url',
            url: targetPath,
            reqId: reqId,
            onlyVisible: true,
          });
        } catch (e2) {}
      }
    }

    pendingNavAcks[reqId] = function () {
      finish(true);
    };

    // Send immediately after focus(), then retry briefly to cover iOS PWA resume/thaw delay.
    dispatchOnce(true);
    retryTmr1 = setTimeout(function () {
      dispatchOnce(true);
    }, 150);
    retryTmr2 = setTimeout(function () {
      dispatchOnce(true);
    }, 350);
    timeoutTmr = setTimeout(function () {
      finish(false);
    }, 600);
  });
}

self.addEventListener('push', function (event) {
  var payload = {
    title: 'Antigravity Hub',
    body: '任务状态已更新，点击查看',
    url: '/',
    cid: '',
    tag: 'agy-hub',
  };
  if (event.data) {
    try {
      var parsed = event.data.json();
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.title === 'string' && parsed.title) payload.title = parsed.title;
        if (typeof parsed.body === 'string' && parsed.body) payload.body = parsed.body;
        payload.url = resolveNotificationTarget(parsed);
        if (isSafeCascadeID(parsed.cid)) payload.cid = parsed.cid;
        else if (isSafeCascadeID(parsed.cascadeId)) payload.cid = parsed.cascadeId;
        if (typeof parsed.tag === 'string' && parsed.tag) payload.tag = parsed.tag;
      }
    } catch (e) {
      try {
        var txt = event.data.text();
        if (txt) payload.body = txt;
      } catch (e2) {}
    }
  }
  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      icon: '/apple-touch-icon.png',
      badge: '/apple-touch-icon.png',
      tag: payload.tag,
      renotify: true,
      data: payload.cid ? { url: payload.url, cid: payload.cid } : { url: payload.url },
    })
  );
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var d = (event.notification && event.notification.data) || {};
  // Support agy-hub push payloads (`data.url` / `data.cid`) and native agy --hub notifications (`data.path` / `data.cascadeId`).
  var targetPath = resolveNotificationTarget(d);
  var targetObj = new URL(targetPath, self.location.origin);
  var targetUrl = targetObj.href;

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clientsList) {
      // Prioritize a same-origin tab already on the target route, then visible/focused tabs, then other same-origin tabs.
      var ordered = clientsList.slice().sort(function (a, b) {
        var score = function (cl) {
          try {
            var u = new URL(cl.url);
            if (u.origin !== self.location.origin) return 3;
            if (isSameRoute(cl.url, targetObj)) return 0;
            if (cl.focused || cl.visibilityState === 'visible') return 1;
            return 2;
          } catch (e) {
            return 3;
          }
        };
        return score(a) - score(b);
      });

      function openFallbackWindow() {
        if (self.clients.openWindow) {
          return self.clients.openWindow(targetUrl);
        }
        return undefined;
      }

      function tryClient(idx) {
        if (idx >= ordered.length) {
          return openFallbackWindow();
        }
        var c = ordered[idx];
        var curObj;
        try {
          curObj = new URL(c.url);
        } catch (e) {
          return tryClient(idx + 1);
        }
        if (curObj.origin !== self.location.origin) {
          return tryClient(idx + 1);
        }
        var sameRoute = targetPath === '/' || isSameRoute(c.url, targetObj);

        // Always focus FIRST while notificationclick user activation is fresh so suspended mobile/iOS PWA windows wake up
        // before receiving navigation messages or fallback WindowClient.navigate().
        var focusPromise =
          typeof c.focus === 'function'
            ? c.focus().catch(function () {
                return c;
              })
            : Promise.resolve(c);

        if (sameRoute) {
          return focusPromise;
        }

        return focusPromise.then(function (focusedClient) {
          var activeClient = focusedClient || c;
          return deliverClientNavMessage(activeClient, targetPath).then(function (acked) {
            if (acked) {
              return activeClient;
            }
            if (typeof activeClient.navigate === 'function') {
              return activeClient
                .navigate(targetUrl)
                .then(function (navClient) {
                  if (navClient && isSameRoute(navClient.url, targetObj)) {
                    return navClient;
                  }
                  return openFallbackWindow();
                })
                .catch(function () {
                  return openFallbackWindow();
                });
            }
            return openFallbackWindow();
          });
        });
      }

      return tryClient(0);
    })
  );
});
