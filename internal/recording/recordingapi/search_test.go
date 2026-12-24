package recordingapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/recording/search"
)

// indexed adds a session whose local recording printed output, and
// indexes it.
func (h *harness) indexed(id, user, target, output string) {
	h.t.Helper()
	h.sessionWith(id, user, target, "local", output)
	if err := h.idx.Index(context.Background(), "r-"+id); err != nil {
		h.t.Fatal(err)
	}
}

func searchURL(q string) string { return "/api/sessions?q=" + url.QueryEscape(q) }

func TestSearch(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.indexed("s1", bob, "vm-b", "kubectl apply -f deploy.yaml")
	h.indexed("s2", cat, "vm-c", "panic: index out of range")
	h.indexed("s3", cat, "vm-b", "kubectl get pods")
	h.session("s4", bob, "vm-b", "local") // not indexed yet
	h.session("s5", bob, "vm-b", "")      // no recording

	for _, c := range []struct {
		user, target, want string
	}{
		{ada, searchURL("kubectl"), "s3,s1"},
		{bob, searchURL("kubectl"), "s3,s1"},
		{cat, searchURL("kubectl"), "s3"},
		{cat, searchURL("panic OR kubectl"), "s3,s2"},
		{bob, searchURL("panic"), ""},
		{ada, searchURL("user_id:u-cat"), "s3,s2"},
		{ada, searchURL("server:vm-b -kubectl"), "s5,s4"},
		{ada, searchURL("kind:exec exit:0"), "s5,s4,s3,s2,s1"},
		{ada, "/api/sessions?from=" + url.QueryEscape(start.Format(time.RFC3339)), "s5,s4,s3,s2,s1"},
		{ada, "/api/sessions?to=" + url.QueryEscape(start.Format(time.RFC3339)), ""},
	} {
		if got, _ := h.ids(c.user, c.target); got != c.want {
			t.Errorf("%s %s = %q, want %q", c.user, c.target, got, c.want)
		}
	}

	// recordings.search all widens a search, but not a list or a read.
	h.searchAll[bob] = true
	if got, _ := h.ids(bob, searchURL("panic")); got != "s2" {
		t.Errorf("searching all = %q", got)
	}
	if got, _ := h.ids(bob, "/api/sessions"); got != "s5,s4,s3,s1" {
		t.Errorf("listing with search all = %q", got)
	}
	if resp := h.do(bob, "/api/sessions/s2"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("reading with search all = %d", resp.StatusCode)
	}
	if got, _ := h.ids(bob, searchURL("panic"), "X-Test-Servers", "vm-b"); got != "" {
		t.Errorf("a token limited to servers searched all: %q", got)
	}
	h.permsErr = errors.New("boom")
	if resp := h.do(bob, searchURL("panic")); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("a failed permission read = %d", resp.StatusCode)
	}
	h.permsErr = nil

	var page gen.SessionPage
	h.do(bob, searchURL(`"apply" user_id:u-bob`)).JSON(t, &page)
	if len(page.Items) != 1 {
		t.Fatalf("items %+v", page.Items)
	}
	sr := page.Items[0].Search
	if sr == nil || !sr.Indexed || sr.Truncated || len(sr.Matches) != 1 || sr.Matches[0].Source != gen.SearchMatchOutput ||
		sr.Matches[0].At != 0.5 {
		t.Fatalf("search %+v", sr)
	}
	var text, hits strings.Builder
	for _, p := range sr.Matches[0].Parts {
		text.WriteString(p.Text)
		if p.Hit != nil && *p.Hit {
			hits.WriteString(p.Text)
		}
	}
	if text.String() != "kubectl apply -f deploy.yaml" || hits.String() != "apply" {
		t.Errorf("parts %q %q", text.String(), hits.String())
	}
	// Sessions found by metadata alone carry no search; a recording not
	// indexed yet says so.
	page = gen.SessionPage{}
	h.do(bob, searchURL("-panic user_id:u-bob")).JSON(t, &page)
	for _, it := range page.Items {
		if it.Search != nil {
			t.Errorf("%s has a search %+v", it.Id, it.Search)
		}
	}
	page = gen.SessionPage{}
	h.do(bob, searchURL("kubectl OR server:vm-b")+"&limit=2").JSON(t, &page)
	if len(page.Items) != 2 || page.Items[0].Id != "s5" || page.Items[0].Search != nil || page.Items[1].Search == nil ||
		page.Items[1].Search.Indexed || page.NextCursor == nil {
		t.Errorf("page %+v", page)
	}

	for _, q := range []string{"q=" + url.QueryEscape("nope:1"), "q=" + url.QueryEscape("k*b"), "q=(", "from=yesterday", "to=x",
		"q=" + url.QueryEscape("k*"), "q=" + url.QueryEscape("aa* bb* cc* dd* ee* ff* gg* hh* ii*")} {
		if resp := h.do(ada, "/api/sessions?"+q); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d", q, resp.StatusCode)
		}
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.indexed("s1", bob, "vm-b", "go test ./... ok")
	h.session("s2", bob, "vm-b", "")

	var sr gen.SessionSearch
	resp := h.do(bob, "/api/sessions/s1/matches?q="+url.QueryEscape(`"go test" user:nobody`))
	resp.JSON(t, &sr)
	if resp.StatusCode != http.StatusOK || !sr.Indexed || len(sr.Matches) != 1 {
		t.Fatalf("matches = %d %+v", resp.StatusCode, sr)
	}
	sr = gen.SessionSearch{}
	h.do(bob, "/api/sessions/s1/matches?q=absent").JSON(t, &sr)
	if !sr.Indexed || len(sr.Matches) != 0 {
		t.Errorf("no matches %+v", sr)
	}
	sr = gen.SessionSearch{}
	h.do(bob, "/api/sessions/s2/matches?q=go").JSON(t, &sr)
	if sr.Indexed || len(sr.Matches) != 0 {
		t.Errorf("unrecorded %+v", sr)
	}
	for _, c := range []struct {
		user, target string
		status       int
	}{
		{cat, "/api/sessions/s1/matches?q=go", http.StatusNotFound},
		{bob, "/api/sessions/nope/matches?q=go", http.StatusNotFound},
		{bob, "/api/sessions/s1/matches", http.StatusBadRequest},
		{bob, "/api/sessions/s1/matches?q=user:bob", http.StatusBadRequest},
		{bob, "/api/sessions/s1/matches?q=(", http.StatusBadRequest},
	} {
		if resp := h.do(c.user, c.target); resp.StatusCode != c.status {
			t.Errorf("%s %s = %d, want %d", c.user, c.target, resp.StatusCode, c.status)
		}
	}
	h.exec(`DROP TABLE recording_text`)
	if resp := h.do(bob, "/api/sessions/s1/matches?q=go"); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("matches with a broken store = %d", resp.StatusCode)
	}
	if resp := h.do(bob, searchURL("go")); resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("search with a broken store = %d", resp.StatusCode)
	}
}

func TestSearchTimeout(t *testing.T) {
	t.Parallel()
	h := newHarness(t, func(o *search.Options) { o.Timeout = time.Nanosecond })
	h.indexed("s1", bob, "vm-b", "go test ./... ok")
	for _, target := range []string{searchURL("go"), "/api/sessions/s1/matches?q=go"} {
		resp := h.do(bob, target)
		var e gen.Error
		resp.JSON(t, &e)
		if resp.StatusCode != http.StatusServiceUnavailable || e.Error.Code != "search_timeout" ||
			!strings.Contains(e.Error.Message, "10 seconds") {
			t.Errorf("%s = %d %+v", target, resp.StatusCode, e)
		}
	}
	// A list without a search has no search timeout.
	if resp := h.do(bob, "/api/sessions"); resp.StatusCode != http.StatusOK {
		t.Errorf("list = %d", resp.StatusCode)
	}
}
