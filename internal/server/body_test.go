package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestDecodeJSON(t *testing.T) {
	t.Parallel()
	type body struct {
		Name string `json:"name"`
	}
	tests := []struct {
		name   string
		ctype  string
		body   string
		status int
		code   string
	}{
		{"valid", "application/json", `{"name":"a"}`, 0, ""},
		{"valid with charset", "application/json; charset=utf-8", `{"name":"a"}` + "\n", 0, ""},
		{"no content type", "", `{"name":"a"}`, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"text plain", "text/plain", `{"name":"a"}`, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"too large", "application/json", `{"name":"` + strings.Repeat("a", 100) + `"}`, http.StatusRequestEntityTooLarge, "payload_too_large"},
		{"unknown field", "application/json", `{"nope":1}`, http.StatusBadRequest, "bad_request"},
		{"not json", "application/json", `nope`, http.StatusBadRequest, "bad_request"},
		{"two values", "application/json", `{"name":"a"} {}`, http.StatusBadRequest, "bad_request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			if tt.ctype != "" {
				r.Header.Set("Content-Type", tt.ctype)
			}
			w := httptest.NewRecorder()
			var b body
			ok := DecodeJSON(w, r, 64, &b)
			if tt.status == 0 {
				if !ok || b.Name != "a" {
					t.Fatalf("DecodeJSON = %v, %+v; body %s", ok, b, w.Body)
				}
				return
			}
			if ok || w.Code != tt.status {
				t.Fatalf("DecodeJSON = %v with %d, want false with %d", ok, w.Code, tt.status)
			}
			var e struct {
				Error struct{ Code string } `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Error.Code != tt.code {
				t.Errorf("error body %s, want code %s", w.Body, tt.code)
			}
		})
	}
}

func TestRequestHTTPS(t *testing.T) {
	t.Parallel()
	explicit := config.AuthProxy{TrustedProxies: []string{"10.0.0.0/8"}, TrustedProxiesExplicit: true}
	defaults := config.AuthProxy{TrustedProxies: config.DefaultTrustedProxies}
	tests := []struct {
		name   string
		remote string
		proto  string
		tls    bool
		proxy  config.AuthProxy
		want   bool
	}{
		{"plain", "203.0.113.5:1234", "", false, explicit, false},
		{"tls", "203.0.113.5:1234", "", true, defaults, true},
		{"trusted proxy https", "10.1.1.1:1234", "https", false, explicit, true},
		{"trusted proxy list", "10.1.1.1:1234", "HTTPS, http", false, explicit, true},
		{"trusted proxy http", "10.1.1.1:1234", "http", false, explicit, false},
		{"untrusted peer", "203.0.113.5:1234", "https", false, explicit, false},
		{"default list trusts no header", "10.1.1.1:1234", "https", false, defaults, false},
		{"no port", "10.1.1.1", "https", false, explicit, true},
		{"unparseable peer", "pipe", "https", false, explicit, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remote
			if tt.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			if tt.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := RequestHTTPS(r, tt.proxy); got != tt.want {
				t.Errorf("RequestHTTPS = %v, want %v", got, tt.want)
			}
		})
	}
}
