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

function extractCascadeIdsFromUrl(urlStr) {
  try {
    var u = new URL(urlStr, self.location.origin);
    if (u.origin !== self.location.origin) return [];
    var m = /^\/(?:c|chat)\/([^/]+)/.exec(u.pathname);
    if (m && m[1]) {
      var decoded = m[1];
      try {
        decoded = decodeURIComponent(m[1]);
      } catch (e) {}
      var parts = decoded.split('+');
      var ids = [];
      for (var i = 0; i < parts.length; i++) {
        if (isSafeCascadeID(parts[i])) ids.push(parts[i]);
      }
      if (ids.length > 0) return ids;
    }
    var q = String(u.searchParams.get('conversationId') || '').trim();
    if (isSafeCascadeID(q)) return [q];
    return [];
  } catch (e) {
    return [];
  }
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

function isSameSession(urlStr, targetCid) {
  if (!isSafeCascadeID(targetCid)) return false;
  var ids = extractCascadeIdsFromUrl(urlStr);
  for (var i = 0; i < ids.length; i++) {
    if (ids[i] === targetCid) return true;
  }
  return false;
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

function isAppleWebKitUA() {
  try {
    var ua = (self.navigator && self.navigator.userAgent) || '';
    if (!ua) return false;
    if (/iP(hone|ad|od)/i.test(ua)) return true;
    return /Macintosh/i.test(ua) && /AppleWebKit/i.test(ua) && !/Chrome|CriOS|FxiOS|Edg|OPR|Firefox/i.test(ua);
  } catch (e) {
    return false;
  }
}

function deliverClientNavMessage(client, msgType, targetPath, targetCid, noteTitle, extra, opts) {
  var reqId = 'nav-' + Date.now() + '-' + (++navReqSeq);
  var retry1Ms = (opts && typeof opts.retry1Ms === 'number') ? opts.retry1Ms : 150;
  var retry2Ms = (opts && typeof opts.retry2Ms === 'number') ? opts.retry2Ms : 350;
  var timeoutMs = (opts && typeof opts.timeoutMs === 'number') ? opts.timeoutMs : 600;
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

    function buildMsg(onlyVisible) {
      var msg = {
        type: msgType,
        url: targetPath,
        cid: targetCid || '',
        title: noteTitle || '',
        reqId: reqId,
      };
      if (extra && typeof extra === 'object') {
        for (var k in extra) {
          if (Object.prototype.hasOwnProperty.call(extra, k)) msg[k] = extra[k];
        }
      }
      if (onlyVisible) msg.onlyVisible = true;
      return msg;
    }

    function dispatchOnce(includeBroadcast) {
      if (settled) return;
      var msg = buildMsg(false);
      try {
        if (client && typeof client.postMessage === 'function') {
          client.postMessage(msg);
        }
      } catch (e) {}
      if (includeBroadcast && navChannel) {
        try {
          navChannel.postMessage(buildMsg(true));
        } catch (e2) {}
      }
    }

    pendingNavAcks[reqId] = function () {
      finish(true);
    };

    // Send immediately, then retry briefly to cover mobile/iOS PWA resume/thaw delay.
    dispatchOnce(true);
    if (retry1Ms > 0 && retry1Ms < timeoutMs) {
      retryTmr1 = setTimeout(function () {
        dispatchOnce(true);
      }, retry1Ms);
    }
    if (retry2Ms > 0 && retry2Ms < timeoutMs) {
      retryTmr2 = setTimeout(function () {
        dispatchOnce(true);
      }, retry2Ms);
    }
    timeoutTmr = setTimeout(function () {
      finish(false);
    }, timeoutMs);
  });
}

self.addEventListener('push', function (event) {
  var payload = {
    title: 'Antigravity Hub',
    body: '任务状态已更新，点击查看',
    url: '/',
    cid: '',
    kind: '',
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
        else payload.cid = extractCascadeIdsFromUrl(payload.url)[0] || '';
        if (typeof parsed.kind === 'string' && parsed.kind) payload.kind = parsed.kind;
        if (typeof parsed.tag === 'string' && parsed.tag) payload.tag = parsed.tag;
      }
    } catch (e) {
      try {
        var txt = event.data.text();
        if (txt) payload.body = txt;
      } catch (e2) {}
    }
  }

  var notifData = payload.cid
    ? { url: payload.url, cid: payload.cid, title: payload.title, kind: payload.kind }
    : { url: payload.url, title: payload.title, kind: payload.kind };

  function showOSNotification(silentMode) {
    var opts = {
      body: payload.body,
      icon: '/apple-touch-icon.png',
      badge: '/apple-touch-icon.png',
      tag: payload.tag,
      renotify: !silentMode,
      data: notifData,
    };
    if (silentMode) opts.silent = true;
    return self.registration.showNotification(payload.title, opts);
  }

  // Test pushes always show an OS notification so the user can verify the push channel even while viewing the app.
  if (payload.kind === 'test') {
    event.waitUntil(showOSNotification(false));
    return;
  }

  event.waitUntil(
    self.clients
      .matchAll({ type: 'window', includeUncontrolled: true })
      .then(function (clientsList) {
        var visibleClients = [];
        for (var i = 0; i < clientsList.length; i++) {
          var cl = clientsList[i];
          if (!cl) continue;
          try {
            var u = new URL(cl.url);
            if (u.origin !== self.location.origin) continue;
          } catch (e) {
            continue;
          }
          if (cl.focused || cl.visibilityState === 'visible') {
            visibleClients.push(cl);
          }
        }
        if (visibleClients.length === 0) {
          return showOSNotification(false);
        }

        // Prefer a visible tab already displaying the target session, otherwise a focused/visible tab.
        visibleClients.sort(function (a, b) {
          var score = function (cl) {
            if (payload.cid && isSameSession(cl.url, payload.cid)) return 0;
            if (cl.focused) return 1;
            return 2;
          };
          return score(a) - score(b);
        });
        var active = visibleClients[0];
        var sameSession = !!(payload.cid && isSameSession(active.url, payload.cid));

        return deliverClientNavMessage(
          active,
          '__agy_inapp_notice',
          payload.url,
          payload.cid,
          payload.title,
          { body: payload.body, kind: payload.kind, sameSession: sameSession },
          { retry1Ms: 120, retry2Ms: 0, timeoutMs: 320 }
        ).then(function (acked) {
          if (acked) {
            if (isAppleWebKitUA()) {
              // Apple enforces userVisibleOnly (revoking subscriptions after ~3 silent pushes without showNotification);
              // show a silent notification and auto-close it shortly after so subscriptions are never revoked.
              return showOSNotification(true).then(function () {
                if (typeof self.registration.getNotifications !== 'function') return undefined;
                return new Promise(function (resolve) {
                  setTimeout(function () {
                    self.registration
                      .getNotifications({ tag: payload.tag })
                      .then(function (list) {
                        for (var j = 0; j < list.length; j++) {
                          try {
                            list[j].close();
                          } catch (e) {}
                        }
                        resolve(undefined);
                      })
                      .catch(function () {
                        resolve(undefined);
                      });
                  }, 1000);
                });
              });
            }
            // Non-Apple browsers permit skipping showNotification() when a same-origin window is visible.
            return undefined;
          }
          // Page did not ACK in time (frozen/unresponsive or just went background): fall back to OS notification.
          return showOSNotification(false);
        });
      })
      .catch(function () {
        return showOSNotification(false);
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
  var targetCid =
    (isSafeCascadeID(d.cid) && d.cid) ||
    (isSafeCascadeID(d.cascadeId) && d.cascadeId) ||
    (extractCascadeIdsFromUrl(targetUrl)[0] || '');
  var noteTitle =
    (typeof d.title === 'string' && d.title) ||
    (event.notification && typeof event.notification.title === 'string' ? event.notification.title : '');

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clientsList) {
      // Prioritize a same-origin tab already on the target session/route, then visible/focused tabs, then other same-origin tabs.
      var ordered = clientsList.slice().sort(function (a, b) {
        var score = function (cl) {
          try {
            var u = new URL(cl.url);
            if (u.origin !== self.location.origin) return 3;
            if ((targetCid && isSameSession(cl.url, targetCid)) || isSameRoute(cl.url, targetObj)) return 0;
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
        var alreadyInSession = !!(targetCid && isSameSession(c.url, targetCid));
        var sameRoute = alreadyInSession || targetPath === '/' || isSameRoute(c.url, targetObj);

        // Always focus FIRST while notificationclick user activation is fresh so suspended mobile/iOS PWA windows wake up
        // before receiving navigation messages or fallback WindowClient.navigate().
        var focusPromise =
          typeof c.focus === 'function'
            ? c.focus().catch(function () {
                return c;
              })
            : Promise.resolve(c);

        if (sameRoute) {
          return focusPromise.then(function (focusedClient) {
            var activeClient = focusedClient || c;
            if (alreadyInSession) {
              // Notify the active session tab to display a non-intrusive toast instead of reloading.
              return deliverClientNavMessage(
                activeClient,
                '__agy_same_session',
                targetPath,
                targetCid,
                noteTitle,
                { kind: typeof d.kind === 'string' ? d.kind : '' }
              ).then(function () {
                return activeClient;
              });
            }
            return activeClient;
          });
        }

        return focusPromise.then(function (focusedClient) {
          var activeClient = focusedClient || c;
          return deliverClientNavMessage(activeClient, '__agy_open_url', targetPath, targetCid, noteTitle).then(
            function (acked) {
              if (acked) {
                return activeClient;
              }
              if (typeof activeClient.navigate === 'function') {
                return activeClient
                  .navigate(targetUrl)
                  .then(function (navClient) {
                    if (navClient && (isSameRoute(navClient.url, targetObj) || (targetCid && isSameSession(navClient.url, targetCid)))) {
                      return navClient;
                    }
                    return openFallbackWindow();
                  })
                  .catch(function () {
                    return openFallbackWindow();
                  });
              }
              return openFallbackWindow();
            }
          );
        });
      }

      return tryClient(0);
    })
  );
});
