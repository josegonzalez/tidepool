package authapi

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/auth"
)

// approve answers the device request with the code as the admin, as the
// approval page does.
func approve(t *testing.T, h *harness, code string, deny bool) {
	t.Helper()
	page, err := h.svc.ListUsers(t.Context(), "", 10)
	if err != nil || len(page) == 0 {
		t.Fatalf("users = %v, %v", page, err)
	}
	// A proxy principal needs no session; the API only collects.
	p := &auth.Principal{User: page[0], Role: auth.RoleAdmin, Method: auth.MethodProxy}
	r := httptest.NewRequest(http.MethodPost, auth.CLILoginPage, nil)
	r = r.WithContext(auth.WithPrincipal(r.Context(), p))
	if deny {
		_, err = h.svc.DenyCLILogin(r, auth.CLILoginRef{Code: code})
	} else {
		if _, err = h.st.DB().Exec(`UPDATE users SET must_change_password = 0, last_proxy_sign_in_at = ?`, start); err != nil {
			t.Fatal(err)
		}
		_, err = h.svc.ApproveCLILogin(r, auth.CLILoginRef{Code: code}, auth.CLILoginChoice{Name: "box", Scope: auth.ScopeRead, Days: 1})
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestCLILoginAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	c := h.client()
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	start := `{"device":true,"client":"box","scope":"vm_control","code_challenge":"` + challenge + `"}`
	collect := `{"code_verifier":"` + verifier + `"}`

	ask := func() gen.CLILogin {
		t.Helper()
		resp := c.do(http.MethodPost, "/api/cli-login", start)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("start = %d", resp.StatusCode)
		}
		var req gen.CLILogin
		resp.JSON(t, &req)
		if req.UserCode == nil || req.ExpiresIn != 600 || req.Interval != 2 {
			t.Fatalf("request = %+v", req)
		}
		return req
	}
	req := ask()
	if resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/token", collect); resp.StatusCode != http.StatusAccepted {
		t.Errorf("pending = %d", resp.StatusCode)
	}
	approve(t, h, *req.UserCode, false)
	resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/token", collect)
	var got gen.CLILoginToken
	resp.JSON(t, &got)
	if resp.StatusCode != http.StatusOK || got.Username != "admin" || got.Token.Name != "box" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("collect = %d %+v", resp.StatusCode, got)
	}
	cli := h.client()
	cli.bearer = got.Value
	if resp := cli.do(http.MethodGet, "/api/me", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("the token = %d", resp.StatusCode)
	}

	req = ask()
	approve(t, h, *req.UserCode, true)
	if resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/token", collect); resp.StatusCode != http.StatusForbidden {
		t.Errorf("denied = %d", resp.StatusCode)
	}

	req = ask()
	for body, want := range map[string]int{`{`: http.StatusBadRequest, `{"code_verifier":"x"}`: http.StatusNotFound, collect: http.StatusNoContent} {
		if resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/cancel", body); resp.StatusCode != want {
			t.Errorf("cancel %s = %d", body, resp.StatusCode)
		}
	}
	if resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/token", collect); resp.StatusCode != http.StatusNotFound {
		t.Errorf("collect a withdrawn request = %d", resp.StatusCode)
	}

	port, state := `"port":40000`, `"state":"`+strings.Repeat("s", 43)+`"`
	loopback := `{"device":false,"client":"","scope":"read","code_challenge":"` + challenge + `",` + port + `,` + state + `}`
	resp = c.do(http.MethodPost, "/api/cli-login", loopback)
	req = gen.CLILogin{}
	resp.JSON(t, &req)
	if resp.StatusCode != http.StatusCreated || req.UserCode != nil || req.CheckCode == nil || len(*req.CheckCode) != 4 {
		t.Errorf("loopback = %d %+v", resp.StatusCode, req)
	}
	for body, want := range map[string]int{
		`{`: http.StatusBadRequest,
		strings.Replace(start, "vm_control", "admin", 1): http.StatusBadRequest,
	} {
		if resp := c.do(http.MethodPost, "/api/cli-login", body); resp.StatusCode != want {
			t.Errorf("start %s = %d", body, resp.StatusCode)
		}
	}
	for body, want := range map[string]int{`{`: http.StatusBadRequest, `{"code_verifier":"x","code":"y"}`: http.StatusNotFound} {
		if resp := c.do(http.MethodPost, "/api/cli-login/"+req.Id+"/token", body); resp.StatusCode != want {
			t.Errorf("collect %s = %d", body, resp.StatusCode)
		}
	}
	for i := 0; ; i++ {
		resp := c.do(http.MethodPost, "/api/cli-login", start)
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") != "" {
			break
		}
		if i > 20 {
			t.Fatal("no limit")
		}
	}
}
