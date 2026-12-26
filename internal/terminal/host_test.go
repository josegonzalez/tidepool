package terminal

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/josegonzalez/tidepool/internal/api/apitest"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
)

const hostID = "hhhhhhhhhhhhhhhhhhhhhhhhhh"

// withHosts gives vera the registered host hostID.
func withHosts(o *Options) {
	o.Hosts = func(_ context.Context, userID, id string) (hosts.Access, error) {
		switch {
		case id == "broken":
			return hosts.Access{}, errors.New("db down")
		case userID != vera.ID || id != hostID:
			return hosts.Access{}, hosts.ErrNotFound
		}
		return hosts.Access{Host: hosts.Host{ID: hostID, Name: "db-1"}, Logins: []string{"deploy"}}, nil
	}
}

// getHost makes a plain request to the host's route, which gets 426 once
// it is past the checks.
func (h *harness) getHost(id, login string, headers map[string]string) (int, string) {
	h.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/hosts/"+id+"/terminal?login="+url.QueryEscape(login), nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.srv.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUpgradeRequired {
		apitest.New(h.t).Check(h.t, req, resp.StatusCode, resp.Header, b)
	}
	return resp.StatusCode, string(b)
}

func TestHostTerminal(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera, withHosts)
	u := "ws" + strings.TrimPrefix(h.srv.URL, "http") + "/api/hosts/" + hostID + "/terminal?login=root&cols=90&rows=40&host=true"
	c, _, err := websocket.Dial(t.Context(), u, &websocket.DialOptions{HTTPClient: h.srv.Client(), HTTPHeader: http.Header{"Origin": {h.srv.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()
	h.sess.exit(0, true)
	if _, s := read(t, c); s != `{"type":"exit","status":0}` {
		t.Errorf("read %q", s)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Whether vera has the login is the gateway's to say.
	want := gateway.WebRequest{User: vera, ClientIP: "192.0.2.1", HostID: hostID, Login: "root", Cols: 90, Rows: 40}
	if len(h.reqs) != 1 || h.reqs[0].HostID != want.HostID || h.reqs[0].Login != want.Login || h.reqs[0].Server != "" || h.reqs[0].Host ||
		h.reqs[0].User.ID != vera.ID || h.reqs[0].ClientIP != want.ClientIP || h.reqs[0].Cols != 90 || h.reqs[0].Rows != 40 {
		t.Errorf("opened %+v, want %+v", h.reqs, want)
	}
}

func TestHostTerminalAccess(t *testing.T) {
	t.Parallel()
	h := newHarness(t, vera, withHosts)
	same := map[string]string{"Origin": h.srv.URL, "Sec-Fetch-Site": "same-origin"}
	for name, c := range map[string]struct {
		id, login string
		headers   map[string]string
		status    int
		code      string
	}{
		"past the checks": {hostID, "deploy", same, 426, ""},
		"no such host":    {"gggggggggggggggggggggggggg", "deploy", same, 404, "not_found"},
		"lookup fails":    {"broken", "deploy", same, 500, "internal_error"},
		"no login":        {hostID, "", same, 400, "invalid_request"},
		"no such login":   {hostID, "deploy+x\x1b[2J", same, 400, "invalid_request"},
		"cross site":      {hostID, "deploy", map[string]string{"Origin": h.srv.URL, "Sec-Fetch-Site": "same-site"}, 403, "cross_origin"},
		"no origin":       {hostID, "deploy", nil, 403, "cross_origin"},
	} {
		status, body := h.getHost(c.id, c.login, c.headers)
		if status != c.status || c.code != "" && !strings.Contains(body, `"code":"`+c.code+`"`) || strings.Contains(body, "[2J") {
			t.Errorf("%s: got %d %s", name, status, body)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reqs) != 0 {
		t.Errorf("opened %+v", h.reqs)
	}
	// Without hosts there is no such route.
	plain := newHarness(t, vera)
	resp, err := plain.srv.Client().Get(plain.srv.URL + "/api/hosts/" + hostID + "/terminal")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("without hosts: %d", resp.StatusCode)
	}
}
