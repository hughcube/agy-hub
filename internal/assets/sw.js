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

self.addEventListener('push', function (event) {
  var payload = {
    title: 'Antigravity Hub',
    body: '任务状态已更新，点击查看',
    url: '/',
    tag: 'agy-hub',
  };
  if (event.data) {
    try {
      var parsed = event.data.json();
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.title === 'string' && parsed.title) payload.title = parsed.title;
        if (typeof parsed.body === 'string' && parsed.body) payload.body = parsed.body;
        var rawTarget =
          (typeof parsed.url === 'string' && parsed.url) ||
          (typeof parsed.path === 'string' && parsed.path) ||
          (isSafeCascadeID(parsed.cascadeId) ? '/c/' + parsed.cascadeId : '');
        if (rawTarget) payload.url = sanitizeSameOriginPath(rawTarget);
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
      data: { url: payload.url },
    })
  );
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var d = (event.notification && event.notification.data) || {};
  // Support both agy-hub push payloads (`data.url`) and native agy --hub notifications (`data.path` / `data.cascadeId`).
  var rawUrl = d.url || d.path || (isSafeCascadeID(d.cascadeId) ? '/c/' + d.cascadeId : '/');
  var targetPath = sanitizeSameOriginPath(rawUrl);
  var targetObj = new URL(targetPath, self.location.origin);
  var targetUrl = targetObj.href;

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clientsList) {
      // Prioritize any same-origin tab already displaying the target route before navigating another tab.
      var ordered = clientsList.slice().sort(function (a, b) {
        var score = function (cl) {
          try {
            var u = new URL(cl.url);
            if (u.origin !== self.location.origin) return 2;
            var exact =
              u.pathname + u.search + u.hash === targetObj.pathname + targetObj.search + targetObj.hash;
            return exact ? 0 : 1;
          } catch (e) {
            return 2;
          }
        };
        return score(a) - score(b);
      });
      function tryClient(idx) {
        if (idx >= ordered.length) {
          if (self.clients.openWindow) {
            return self.clients.openWindow(targetUrl);
          }
          return undefined;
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
        var sameRoute =
          targetPath === '/' ||
          curObj.pathname + curObj.search + curObj.hash === targetObj.pathname + targetObj.search + targetObj.hash;
        var navPromise;
        if (!sameRoute) {
          if (typeof c.navigate === 'function') {
            navPromise = c.navigate(targetUrl).catch(function () {
              try { c.postMessage({ type: '__agy_open_url', url: targetPath }); } catch (e2) {}
              return c;
            });
          } else {
            try { c.postMessage({ type: '__agy_open_url', url: targetPath }); } catch (e3) {}
            navPromise = Promise.resolve(c);
          }
        } else {
          navPromise = Promise.resolve(c);
        }
        return navPromise
          .then(function (nc) {
            var targetClient = nc || c;
            if (typeof targetClient.focus === 'function') {
              return targetClient.focus().catch(function () {
                return undefined;
              });
            }
            return undefined;
          })
          .catch(function () {
            return tryClient(idx + 1);
          });
      }
      return tryClient(0);
    })
  );
});
