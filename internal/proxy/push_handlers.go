package proxy

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/hughcube/agy-hub/internal/assets"
)

func (s *Server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	raw, _ := assets.ServiceWorkerJS()
	w.Header().Set("Service-Worker-Allowed", "/")
	s.serveStaticBytes(w, r, "application/javascript; charset=utf-8", "no-cache", raw, nil, false)
}

func (s *Server) handlePushStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		writePlain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}
	var endpoint string
	if r.Method == http.MethodPost {
		raw, ok := s.checkFiveGateJSON(w, r)
		if !ok {
			return
		}
		if len(raw) > 0 {
			var body struct {
				Endpoint string `json:"endpoint"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
				return
			}
			endpoint = strings.TrimSpace(body.Endpoint)
		}
	}
	if s.hooks.PushStatus == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":               false,
			"subscription_count":    0,
			"subscribed":            false,
			"suppress_when_visible": false,
		})
		return
	}
	code, resp := s.hooks.PushStatus(endpoint)
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		return
	}
	writeJSON(w, code, resp)
}

func (s *Server) handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if s.hooks.PushSubscribe == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "web push disabled"})
		return
	}
	code, resp := s.hooks.PushSubscribe(req.Endpoint, req.Keys.P256dh, req.Keys.Auth, r.Header.Get("User-Agent"))
	writeJSON(w, code, resp)
}

func (s *Server) handlePushUnsubscribe(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		Endpoint string `json:"endpoint"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
			return
		}
	}
	if s.hooks.PushUnsubscribe == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": false, "subscription_count": 0})
		return
	}
	code, resp := s.hooks.PushUnsubscribe(req.Endpoint)
	writeJSON(w, code, resp)
}

func (s *Server) handlePushTest(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.checkFiveGateJSON(w, r); !ok {
		return
	}
	if s.hooks.PushTest == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "web push disabled"})
		return
	}
	code, resp := s.hooks.PushTest(r.Context())
	writeJSON(w, code, resp)
}

func (s *Server) handlePushPresence(w http.ResponseWriter, r *http.Request) {
	raw, ok := s.checkFiveGateJSON(w, r)
	if !ok {
		return
	}
	var req struct {
		CID     string `json:"cid"`
		Visible bool   `json:"visible"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
			return
		}
	}
	if s.hooks.PushPresence != nil {
		cid := strings.TrimSpace(req.CID)
		if len(cid) > 128 || (cid != "" && !safeSyncCIDRe.MatchString(cid)) {
			cid = ""
		}
		s.hooks.PushPresence(cid, req.Visible)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
