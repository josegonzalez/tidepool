package ui

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homeseed"
)

func TestServerHomeApply(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	// A server that isn't running offers nothing.
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "Re-apply home files")
	s.running(v)
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "Re-apply home files",
		`action="/vms/`+v.ID+`/home/apply"`, `href="/account/home"`)
	// Another's server offers nothing, even to an admin, who can't apply.
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", "ada"), "Re-apply home files")
	if w := s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{}, "X-Test-User", "ada"); w.Code != http.StatusForbidden {
		t.Errorf("admin = %d", w.Code)
	}

	// Without a tunnel it says to try again.
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{}), http.StatusConflict, "agent connected")
	overwrite := true
	var confirms []bool
	s.HomeApply = func(_ context.Context, _ string, prev *homeseed.Preview) (homeseed.Result, error) {
		confirms = append(confirms, prev != nil)
		var r homeseed.Result
		r.Wrote(".bash\u200brc", overwrite)
		r.Skip("li\u202enk", "a symbolic link")
		return r, nil
	}
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{}), http.StatusOK, "1 files would be written",
		"would be overwritten", `<li class="as-sent">.bash\u200brc</li>`, "value=\".bash\u200brc\"", "1 skipped", `li\u202enk: a symbolic link`, `name="confirm" value="true"`,
		"Overwrite and apply", `data-home-apply="preview"`)
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{"confirm": {"true"}}), http.StatusOK,
		"Wrote 1 files", "replacing 1 files", `data-home-apply="done"`)
	if len(confirms) != 2 || confirms[0] || !confirms[1] {
		t.Errorf("confirms = %v", confirms)
	}
	overwrite = false
	expectPage(t, s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{}), http.StatusOK,
		"No file in your home would be overwritten.", ">Apply</button>")
	// Unknown servers and unread forms.
	if w := s.send(http.MethodPost, "/vms/nope/home/apply", url.Values{}); w.Code != http.StatusNotFound {
		t.Errorf("unknown = %d", w.Code)
	}
	if w := s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no form = %d", w.Code)
	}
	// Another failure is the server's.
	s.Store.DB().Exec(`DROP TABLE audit_events`) //nolint:errcheck
	s.HomeApply = func(context.Context, string, *homeseed.Preview) (homeseed.Result, error) {
		return homeseed.Result{}, nil
	}
	if w := s.send(http.MethodPost, "/vms/"+v.ID+"/home/apply", url.Values{"confirm": {"true"}}); w.Code != http.StatusInternalServerError {
		t.Errorf("broken = %d", w.Code)
	}
}
