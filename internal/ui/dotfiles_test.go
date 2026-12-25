package ui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
)

func TestDotfilesTab(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, `<a href="/account/dotfiles">Dotfiles</a>`)
	w := v.send(http.MethodGet, "/account/dotfiles", nil)
	expectPage(t, w, http.StatusOK, "<title>Dotfiles · Tidepool</title>",
		`<a href="/account/dotfiles" class="active" aria-current="page">Dotfiles</a>`, `name="repo"`, `name="command"`, `name="script"`,
		"<code>install.sh</code>, <code>bootstrap.sh</code>, <code>setup.sh</code>", "Private repositories", ".git-credentials",
		"never as root", "tidepool dotfiles run")
	lacks(t, w, ">Saved ")

	// Saving, with a textarea's line endings made sh's.
	expectRedirect(t, v.send(http.MethodPost, "/account/dotfiles", url.Values{"repo": {" git@example.com:ada/dotfiles.git "},
		"command": {"make install"}, "script": {"echo <hi>\r\ntrue\r\n"}}), "/account/dotfiles?done=saved")
	expectPage(t, v.send(http.MethodGet, "/account/dotfiles?done=saved", nil), http.StatusOK, "Your dotfiles settings are saved.",
		`value="git@example.com:ada/dotfiles.git"`, `value="make install"`, "echo &lt;hi&gt;\ntrue\n</textarea>", ">Saved ")
	set, err := s.dots.Get(t.Context(), v.userID(t))
	if err != nil || set.Script != "echo <hi>\ntrue\n" || set.Repo != "git@example.com:ada/dotfiles.git" {
		t.Errorf("saved = %+v, %v", set, err)
	}
	// A refusal keeps what was typed, and what was saved.
	expectPage(t, v.send(http.MethodPost, "/account/dotfiles", url.Values{"repo": {"https://ada:pw@example.com/x.git"},
		"script": {"kept"}}), http.StatusBadRequest, "The repo ", `value="https://ada:pw@example.com/x.git"`, `aria-invalid="true"`,
		">kept</textarea>")
	expectPage(t, v.send(http.MethodPost, "/account/dotfiles", url.Values{"command": {"make"}}), http.StatusBadRequest, "The command ")
	if set, _ := s.dots.Get(t.Context(), v.userID(t)); set.Command != "make install" {
		t.Errorf("a refused save changed %+v", set)
	}
	expectPage(t, v.send(http.MethodPost, "/account/dotfiles", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	// A script of only blanks is none: emptying every field removes the
	// settings.
	expectRedirect(t, v.send(http.MethodPost, "/account/dotfiles", url.Values{"script": {" \r\n"}}), "/account/dotfiles?done=saved")
	if set, _ := s.dots.Get(t.Context(), v.userID(t)); !set.Empty() {
		t.Errorf("emptied = %+v", set)
	}
	// A store that fails is the server's error.
	if _, err := s.st.DB().Exec(`DROP TABLE user_dotfiles`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, v.send(http.MethodGet, "/account/dotfiles", nil), http.StatusInternalServerError, "Something went wrong.")
	expectPage(t, v.send(http.MethodPost, "/account/dotfiles", url.Values{"script": {"x"}}), http.StatusInternalServerError,
		"Something went wrong.")
}

func TestServerDotfilesRun(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	// A server that isn't running offers nothing.
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "Run dotfiles again")
	s.running(v)
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "Run dotfiles again",
		`action="/vms/`+v.ID+`/dotfiles/run"`, `href="/account/dotfiles"`)
	// Another's server offers nothing, even to an admin, who can't run
	// them.
	path := "/vms/" + v.ID + "/dotfiles/run"
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil, "X-Test-User", "ada"), "Run dotfiles again")
	if w := s.send(http.MethodPost, path, url.Values{}, "X-Test-User", "ada"); w.Code != http.StatusForbidden {
		t.Errorf("admin = %d", w.Code)
	}
	// Without a tunnel it says to try again.
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "<title>Dotfiles on brave-otter · Tidepool</title>",
		"data-dotfiles-error", "The dotfiles can&#39;t be run", `href="/vms/`+v.ID+`"`)
	var run int64
	answer := vms.DotfilesStarted
	var failure error
	s.DotfilesRun = func(_ context.Context, _ string, id int64) (vms.AgentAnswer, error) {
		if id == 0 {
			return vms.AgentAnswer{State: vms.DotfilesTaken}, nil
		}
		run = id
		return vms.AgentAnswer{State: answer}, failure
	}
	// A run that starts goes back to the server's page, whose progress
	// log shows it as it goes.
	expectRedirect(t, s.send(http.MethodPost, path, url.Values{}), "/vms/"+v.ID+"#progress-heading")
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "dotfiles started: the owner asked to run their dotfiles again",
		"the progress log below shows each step")
	// One run at a time on a server.
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "A dotfiles run is under way on this server")
	// The agent's lines are the run's, and its end frees the server.
	for status, detail := range map[string]string{vms.StatusFailed: "install.sh failed: exit status 1\nlinked <.bashrc>"} {
		if err := s.Service.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: run, Status: status, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, "progress-failed",
		"dotfiles failed: install.sh failed: exit status 1\nlinked &lt;.bashrc&gt;")
	// Unknown servers and unread forms.
	if w := s.send(http.MethodPost, "/vms/nope/dotfiles/run", url.Values{}); w.Code != http.StatusNotFound {
		t.Errorf("unknown = %d", w.Code)
	}
	if w := s.send(http.MethodPost, path, nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no form = %d", w.Code)
	}
	// The agent's failure says why, and so does an agent that is busy.
	failure = errors.New("the server has no owner's account yet")
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "the server has no owner&#39;s account yet")
	answer, failure = vms.DotfilesTaken, nil
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusConflict, "A dotfiles run is under way")
	// More than the minute's runs is refused.
	answer = vms.DotfilesStarted
	for range vms.MaxDotfilesRuns {
		if w := s.send(http.MethodPost, path, url.Values{}); w.Code == http.StatusSeeOther {
			if err := s.Service.ReportDotfiles(t.Context(), v.ID, vms.DotfilesReport{Run: run, Status: vms.StatusSucceeded}); err != nil {
				t.Fatal(err)
			}
		}
	}
	expectPage(t, s.send(http.MethodPost, path, url.Values{}), http.StatusTooManyRequests, "too many dotfiles runs")
	// Another failure is the server's.
	s.Clock.Advance(2 * time.Minute)
	s.Store.DB().Exec(`DROP TABLE audit_events`) //nolint:errcheck
	if w := s.send(http.MethodPost, path, url.Values{}); w.Code != http.StatusInternalServerError {
		t.Errorf("broken = %d", w.Code)
	}
}

// TestCreateServerWithRepo: the new server form takes a repository and
// a branch, and the server's page shows them.
func TestCreateServerWithRepo(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	expectPage(t, s.send(http.MethodGet, "/vms/new", nil), http.StatusOK, `id="server_repo"`, `id="server_branch"`)
	w := s.send(http.MethodPost, "/vms", url.Values{"name": {"brave-otter"}, "template": {s.Template.ID},
		"repo": {" https://example.com/acme/api.git "}, "branch": {" main "}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create = %d: %s", w.Code, w.Body)
	}
	list, err := s.Service.List(s.Ctx, vms.Filter{Name: "brave-otter"})
	if err != nil || len(list) != 1 || list[0].Repo != "https://example.com/acme/api.git" || list[0].Branch != "main" {
		t.Fatalf("created %+v, %v", list, err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+list[0].ID, nil), http.StatusOK, "Repository", "https://example.com/acme/api.git (main)")
	// Refusals keep the form, with what was typed.
	expectPage(t, s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "repo": {"https://bob:pw@example.com/x.git"},
		"branch": {"dev"}}), http.StatusBadRequest, "The repo", `value="https://bob:pw@example.com/x.git"`, `value="dev"`)
	w = s.send(http.MethodPost, "/vms", url.Values{"template": {s.Template.ID}, "branch": {"dev"}})
	expectPage(t, w, http.StatusBadRequest, "The branch")
	if !strings.Contains(w.Body.String(), `id="server_branch"`) {
		t.Error("the form is gone")
	}
}
