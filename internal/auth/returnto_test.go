package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A plain form post without a session goes to the sign-in page and back
// to the page the form was on.
func TestReturnTo(t *testing.T) {
	t.Parallel()
	form := func(referer string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://example.com/account/keys/x/delete", strings.NewReader("a=b"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if referer != "" {
			r.Header.Set("Referer", referer)
		}
		return r
	}
	for _, tc := range []struct {
		r    *http.Request
		page bool
		want string
	}{
		{httptest.NewRequest(http.MethodGet, "http://example.com/account?x=1", nil), true, "/account?x=1"},
		{form("http://example.com/account/keys"), true, "/account/keys"},
		{form("http://evil.example/account/keys"), true, "/"},
		{form("%zz"), true, "/"},
		{form(""), true, "/"},
		{httptest.NewRequest(http.MethodPost, "http://example.com/account", strings.NewReader("{}")), false, "/"},
	} {
		if got := pageRequest(tc.r); got != tc.page {
			t.Errorf("pageRequest(%s %s) = %v", tc.r.Method, tc.r.Header.Get("Referer"), got)
		}
		if got := returnTo(tc.r); got != tc.want {
			t.Errorf("returnTo(%s) = %q, want %q", tc.r.Header.Get("Referer"), got, tc.want)
		}
	}
}
