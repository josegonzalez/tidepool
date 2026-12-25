package ui

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// upload posts a multipart form with the archive as name.
func (v *visitor) upload(target, field, name string, data []byte) *httptest.ResponseRecorder {
	v.s.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("note", "ignored")
	if field != "" {
		fw, _ := mw.CreateFormFile(field, name)
		_, _ = fw.Write(data)
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for _, c := range v.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	v.s.h.ServeHTTP(w, req)
	return w
}

func testZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("bin/tool")
	_, _ = f.Write([]byte("#!/bin/sh\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHomeFilesTab(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, `<a href="/account/home">Home files</a>`)
	expectPage(t, v.send(http.MethodGet, "/account/home", nil), http.StatusOK, "<title>Home files · Tidepool</title>",
		`<a href="/account/home" class="active" aria-current="page">Home files</a>`, `data-empty="home-files"`, `data-empty="archives"`,
		"0 of 100", `value="0644"`, "0 B of 200.0 MB", `enctype="multipart/form-data"`, "{{user.username}}")

	// Adding a file, with its errors.
	expectPage(t, v.send(http.MethodPost, "/account/home/files", url.Values{"path": {"../x"}, "mode": {"0644"}, "content": {"hi"}}),
		http.StatusBadRequest, "The path ", `value="../x"`, ">hi</textarea>")
	expectRedirect(t, v.send(http.MethodPost, "/account/home/files", url.Values{"path": {".gitconfig"}, "mode": {"0600"},
		"content": {"[user]\r\n"}}), "/account/home?done=added")
	w := v.send(http.MethodGet, "/account/home?done=added", nil)
	expectPage(t, w, http.StatusOK, "The home file is added.", `data-file=".gitconfig"`, "0600", "1 of 100")
	expectPage(t, v.send(http.MethodPost, "/account/home/files", url.Values{"path": {".gitconfig"}}), http.StatusConflict,
		"You have a home file with that path already.")
	id := regexp.MustCompile(`action="/account/home/files/([^/"]+)"`).FindStringSubmatch(w.Body.String())
	if id == nil {
		t.Fatal("no edit form")
	}
	// Editing it, and an edit that fails keeps what was typed open.
	expectRedirect(t, v.send(http.MethodPost, "/account/home/files/"+id[1], url.Values{"path": {".gitconfig"}, "mode": {"0644"},
		"content": {"[core]\n"}}), "/account/home?done=saved")
	expectPage(t, v.send(http.MethodPost, "/account/home/files/"+id[1], url.Values{"path": {".gitconfig"}, "mode": {"9999"},
		"content": {"kept"}}), http.StatusBadRequest, "The mode ", "<details open>", ">kept</textarea>")
	files, _ := s.homes.Files(t.Context(), v.userID(t))
	if len(files) != 1 || files[0].Content != "[core]\n" {
		t.Errorf("files = %+v", files)
	}
	expectRedirect(t, v.send(http.MethodPost, "/account/home/files/"+id[1]+"/delete", url.Values{}), "/account/home?done=deleted")
	expectPage(t, v.send(http.MethodPost, "/account/home/files/"+id[1]+"/delete", url.Values{}), http.StatusNotFound,
		"That file or archive was already deleted.")
	expectPage(t, v.send(http.MethodPost, "/account/home/files/"+id[1], url.Values{"path": {"x"}}), http.StatusNotFound,
		"already deleted")
	expectPage(t, v.send(http.MethodPost, "/account/home/files", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	expectPage(t, v.send(http.MethodPost, "/account/home/files/x", nil), http.StatusUnsupportedMediaType)

	// Archives.
	expectRedirect(t, v.upload("/account/home/archives", "archive", `C:\Users\ada\tools.zip`, testZip(t)), "/account/home?done=uploaded")
	w = v.send(http.MethodGet, "/account/home?done=uploaded", nil)
	expectPage(t, w, http.StatusOK, "The archive is uploaded.", ">tools.zip</td>", "zip", "of 200.0 MB")
	expectPage(t, v.upload("/account/home/archives", "archive", "junk.zip", []byte("not an archive")), http.StatusBadRequest)
	expectPage(t, v.upload("/account/home/archives", "", "", nil), http.StatusBadRequest, "Choose an archive to upload.")
	expectPage(t, v.send(http.MethodPost, "/account/home/archives", url.Values{}), http.StatusUnsupportedMediaType, "multipart/form-data")
	aid := regexp.MustCompile(`action="/account/home/archives/([^/"]+)/delete"`).FindStringSubmatch(w.Body.String())
	if aid == nil {
		t.Fatal("no archive delete form")
	}
	expectRedirect(t, v.send(http.MethodPost, "/account/home/archives/"+aid[1]+"/delete", url.Values{}), "/account/home?done=removed")
	expectPage(t, v.send(http.MethodPost, "/account/home/archives/"+aid[1]+"/delete", url.Values{}), http.StatusNotFound)
}

// userID is the signed-in visitor's user's id.
func (v *visitor) userID(t *testing.T) string {
	t.Helper()
	users, err := v.s.svc.ListUsers(context.Background(), "", 1)
	if err != nil || len(users) == 0 {
		t.Fatal(err)
	}
	return users[0].ID
}

func TestHomeErrors(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		homefiles.ErrTooManyFiles:    "the most allowed",
		homefiles.ErrArchiveTooLarge: "at most 50 MB",
		homefiles.ErrArchivesFull:    "at most 200 MB in all",
	} {
		if _, msg := homeError(err); !strings.Contains(msg, want) {
			t.Errorf("%v = %q", err, msg)
		}
	}
	if status, _ := homeError(errors.New("x")); status != 0 {
		t.Errorf("unknown = %d", status)
	}
	if fp := readProblem(&http.MaxBytesError{Limit: 1}); fp.status != http.StatusRequestEntityTooLarge {
		t.Errorf("too large = %+v", fp)
	}
	if fp := readProblem(errors.New("x")); fp.status != http.StatusBadRequest {
		t.Errorf("bad = %+v", fp)
	}
	for n, want := range map[int64]string{10: "10 B", 2048: "2.0 KB", 3 << 20: "3.0 MB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%d) = %q", n, got)
		}
	}
}

func TestHomeFilesTabFailures(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	if _, err := s.st.DB().Exec(`DROP TABLE home_archives`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, v.send(http.MethodGet, "/account/home", nil), http.StatusInternalServerError, "Something went wrong")
	expectPage(t, v.upload("/account/home/archives", "archive", "a.zip", testZip(t)), http.StatusInternalServerError)
}

func TestTemplateHomeFilesPage(t *testing.T) {
	t.Parallel()
	s := newEditorSite(t)
	spec, err := config.SpecFromMap(map[string]any{"provider": "docker"})
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := s.svc.Create(t.Context(), "U1", "go-dev", spec)
	if err != nil {
		t.Fatal(err)
	}
	page := "/admin/templates/" + tpl.ID
	// The editor counts the files and links to their page.
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, `data-home-files="0"`, "Home files (0)", `href="`+page+`/home-files"`)
	expectPage(t, s.send(http.MethodGet, "/admin/templates/new", nil), http.StatusOK, "add them once the template is created")
	expectPage(t, s.send(http.MethodGet, page+"/home-files", nil), http.StatusOK, "Home files and secrets: go-dev", "Add a home file", "Publish v2",
		`name="base_version" value="1"`, "Add a secret ref", `There are no <a href="/admin/secret-stores">secret stores</a> yet.`)

	form := url.Values{"path": {".bashrc", ""}, "mode": {"0600", "0644"}, "content": {"hi {{user.name}}\r\n", ""},
		"base_version": {"1"}}
	expectRedirect(t, s.send(http.MethodPost, page+"/home-files", form), page+"/home-files?published=2")
	expectPage(t, s.send(http.MethodGet, page+"/home-files?published=2", nil), http.StatusOK, "Published version 2.",
		`data-file=".bashrc"`, "Remove this file")
	got, _ := s.svc.Get(t.Context(), tpl.ID)
	if len(got.Settings.HomeFiles) != 1 || got.Settings.HomeFiles[0] != (homeseed.File{Path: ".bashrc", Mode: "0600", Content: "hi {{user.name}}\n"}) {
		t.Errorf("files = %+v", got.Settings.HomeFiles)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, "Home files (1)")
	// Saving the editor keeps them.
	keep := editorForm(got.Settings.FlatValues())
	keep.Set("name", "go-dev")
	keep.Set("f.idle_timeout", "3h")
	keep.Set("base_version", "2")
	expectRedirect(t, s.send(http.MethodPost, page, keep), page+"?published=3")
	if got, _ = s.svc.Get(t.Context(), tpl.ID); len(got.Settings.HomeFiles) != 1 {
		t.Errorf("the editor dropped the files: %+v", got.Settings.HomeFiles)
	}
	// Nothing changed.
	same := url.Values{"path": {".bashrc"}, "mode": {"0600"}, "content": {"hi {{user.name}}\n"}, "base_version": {"3"}}
	expectRedirect(t, s.send(http.MethodPost, page+"/home-files", same), page+"/home-files?saved=1")
	expectPage(t, s.send(http.MethodGet, page+"/home-files?saved=1", nil), http.StatusOK, "Nothing changed")
	// Problems, and a stale version.
	bad := url.Values{"path": {"../x"}, "mode": {"0644"}, "content": {""}, "base_version": {"3"}}
	expectPage(t, s.send(http.MethodPost, page+"/home-files", bad), http.StatusBadRequest, "can&#39;t be published", "home_files[0].path",
		`value="../x"`)
	stale := url.Values{"path": {".x"}, "base_version": {"1"}}
	expectPage(t, s.send(http.MethodPost, page+"/home-files", stale), http.StatusConflict, "Someone published a new version")
	// Removing the file.
	gone := url.Values{"path": {".bashrc", ""}, "mode": {"0600", ""}, "content": {"", ""}, "remove": {"0"}, "base_version": {"3"}}
	expectRedirect(t, s.send(http.MethodPost, page+"/home-files", gone), page+"/home-files?published=4")
	if got, _ = s.svc.Get(t.Context(), tpl.ID); len(got.Settings.HomeFiles) != 0 {
		t.Errorf("files after removing = %+v", got.Settings.HomeFiles)
	}
	// Unknown templates, and forms that aren't.
	if w := s.send(http.MethodGet, "/admin/templates/nope/home-files", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown = %d", w.Code)
	}
	if w := s.send(http.MethodPost, "/admin/templates/nope/home-files", url.Values{}); w.Code != http.StatusNotFound {
		t.Errorf("unknown post = %d", w.Code)
	}
	if w := s.send(http.MethodPost, page+"/home-files", nil); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("no form = %d", w.Code)
	}
}

func TestHomeFormRows(t *testing.T) {
	t.Parallel()
	rows := homeFormRows([]homeseed.File{{Path: "a"}}, false)
	if len(rows) != 2 || rows[0].Mode != "0644" || rows[1].Path != "" {
		t.Errorf("rows = %+v", rows)
	}
	if rows := homeFormRows([]homeseed.File{{Path: "a"}}, true); len(rows) != 1 {
		t.Errorf("read-only rows = %+v", rows)
	}
}
