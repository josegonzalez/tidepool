package homefiles_test

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type env struct {
	st    *store.Store
	clock *clock.Fake
	rec   *audit.Recorder
	svc   *homefiles.Service
	ctx   context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{st: storetest.New(t), clock: clock.NewFake(start)}
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock})
	e.svc = homefiles.New(homefiles.Options{Store: e.st, Recorder: e.rec, Clock: e.clock})
	e.ctx = audit.WithActor(t.Context(), audit.Actor{Kind: audit.KindUser, ID: "u1", Name: "ana"})
	return e
}

func (e *env) actions(t *testing.T) []string {
	t.Helper()
	rows, err := e.st.ReadDB().QueryContext(t.Context(), `SELECT action, coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, d string
		_ = rows.Scan(&a, &d)
		if strings.Contains(d, "secret-text") {
			t.Errorf("the audit log holds a file's text: %s", d)
		}
		out = append(out, a)
	}
	return out
}

func makeTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	f, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: ".bashrc", Content: "secret-text"})
	if err != nil {
		t.Fatal(err)
	}
	if f.Mode != homeseed.DefaultMode || f.ID == "" {
		t.Errorf("file = %+v", f)
	}
	if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: ".bashrc"}); !errors.Is(err, homefiles.ErrPathTaken) {
		t.Errorf("duplicate = %v", err)
	}
	if _, err := e.svc.CreateFile(e.ctx, "u2", homeseed.File{Path: ".bashrc"}); err != nil {
		t.Errorf("another user's file: %v", err)
	}
	var ie *homefiles.InputError
	if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "../x"}); !errors.As(err, &ie) || ie.Field != "path" ||
		!strings.Contains(err.Error(), "path") {
		t.Errorf("bad path = %v", err)
	}
	if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "x", Secret: "s"}); !errors.As(err, &ie) || ie.Field != "secret" {
		t.Errorf("secret ref = %v", err)
	}
	g, _ := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: ".vimrc", Mode: "0600"})
	newPath, mode, content := ".config/vim", "0640", "set nu secret-text"
	g, err = e.svc.UpdateFile(e.ctx, "u1", g.ID, homefiles.Change{Path: &newPath, Mode: &mode, Content: &content})
	if err != nil || g.Path != newPath || g.Mode != 0o640 || g.Content != content {
		t.Fatalf("update = %+v, %v", g, err)
	}
	taken := ".bashrc"
	if _, err := e.svc.UpdateFile(e.ctx, "u1", g.ID, homefiles.Change{Path: &taken}); !errors.Is(err, homefiles.ErrPathTaken) {
		t.Errorf("rename onto another = %v", err)
	}
	bad := "7777"
	if _, err := e.svc.UpdateFile(e.ctx, "u1", g.ID, homefiles.Change{Mode: &bad}); !errors.As(err, &ie) {
		t.Errorf("bad mode = %v", err)
	}
	if _, err := e.svc.UpdateFile(e.ctx, "u2", g.ID, homefiles.Change{}); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("another user's update = %v", err)
	}
	files, err := e.svc.Files(e.ctx, "u1")
	if err != nil || len(files) != 2 || files[0].Path != ".bashrc" || files[1].Path != ".config/vim" {
		t.Fatalf("files = %+v, %v", files, err)
	}
	seed, _ := e.svc.SeedFiles(e.ctx, "u1")
	if seed[1].Mode != "0640" || seed[1].Content != content {
		t.Errorf("seed = %+v", seed)
	}
	if got, err := e.svc.File(e.ctx, "u1", g.ID); err != nil || got.Path != newPath {
		t.Errorf("File = %+v, %v", got, err)
	}
	if _, err := e.svc.File(e.ctx, "u2", g.ID); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("another user's File = %v", err)
	}
	if err := e.svc.DeleteFile(e.ctx, "u2", g.ID); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("another user's delete = %v", err)
	}
	if err := e.svc.DeleteFile(e.ctx, "u1", g.ID); err != nil {
		t.Fatal(err)
	}
	want := []string{"home_file.create", "home_file.create", "home_file.create", "home_file.update", "home_file.delete"}
	if got := e.actions(t); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

func TestFileLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	big := strings.Repeat("x", homeseed.MaxFileBytes)
	for i := range homeseed.MaxFilesBytes / homeseed.MaxFileBytes {
		if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "f" + strings.Repeat("x", i), Content: big}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "more", Content: "x"}); !errors.Is(err, homefiles.ErrTooManyFiles) {
		t.Errorf("over the size = %v", err)
	}
	f, _ := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "empty"})
	more := "y"
	if _, err := e.svc.UpdateFile(e.ctx, "u1", f.ID, homefiles.Change{Content: &more}); !errors.Is(err, homefiles.ErrTooManyFiles) {
		t.Errorf("update over the size = %v", err)
	}
	e2 := newEnv(t)
	for i := range homeseed.MaxFiles {
		if _, err := e2.svc.CreateFile(e2.ctx, "u1", homeseed.File{Path: "f" + strings.Repeat("x", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e2.svc.CreateFile(e2.ctx, "u1", homeseed.File{Path: "one-more"}); !errors.Is(err, homefiles.ErrTooManyFiles) {
		t.Errorf("over the count = %v", err)
	}
}

func TestArchives(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := makeTar(t, map[string]string{".bashrc": "x"})
	a, err := e.svc.AddArchive(e.ctx, "u1", "dotfiles.tar", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if a.Format != homeseed.FormatTar || a.Size != int64(len(data)) || len(a.SHA256) != 64 {
		t.Errorf("archive = %+v", a)
	}
	e.clock.Advance(time.Minute)
	b, err := e.svc.AddArchive(e.ctx, "u1", "second.tar", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	list, err := e.svc.Archives(e.ctx, "u1")
	if err != nil || len(list) != 2 || list[0].ID != a.ID || list[1].ID != b.ID {
		t.Fatalf("archives = %+v, %v", list, err)
	}
	got, err := e.svc.Archive(e.ctx, "u1", a.ID)
	if err != nil || got.ID != a.ID {
		t.Errorf("Archive = %+v, %v", got, err)
	}
	var body bytes.Buffer
	if n, err := e.svc.CopyArchive(e.ctx, a.ID, &body); err != nil || n != int64(len(data)) || !bytes.Equal(body.Bytes(), data) {
		t.Errorf("CopyArchive = %d, %v", n, err)
	}
	if _, err := e.svc.Archive(e.ctx, "u2", a.ID); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("another user's archive = %v", err)
	}
	if _, err := e.svc.CopyArchive(e.ctx, "nope", &body); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("no archive = %v", err)
	}
	var ie *homefiles.InputError
	if _, err := e.svc.AddArchive(e.ctx, "u1", "a/b", bytes.NewReader(data)); !errors.As(err, &ie) || ie.Field != "name" {
		t.Errorf("bad name = %v", err)
	}
	if _, err := e.svc.AddArchive(e.ctx, "u1", "x", strings.NewReader("not an archive")); !errors.As(err, &ie) || ie.Field != "archive" {
		t.Errorf("not an archive = %v", err)
	}
	if err := e.svc.DeleteArchive(e.ctx, "u2", a.ID); !errors.Is(err, homefiles.ErrNotFound) {
		t.Errorf("another user's delete = %v", err)
	}
	if err := e.svc.DeleteArchive(e.ctx, "u1", a.ID); err != nil {
		t.Fatal(err)
	}
	want := "home_archive.create,home_archive.create,home_archive.delete"
	if got := strings.Join(e.actions(t), ","); got != want {
		t.Errorf("audit = %s", got)
	}
}

// zeros is a reader of n zero bytes.
type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	if z.n <= 0 {
		return 0, errEOF
	}
	n := min(int64(len(p)), z.n)
	clear(p[:n])
	z.n -= n
	return int(n), nil
}

var errEOF = errors.New("EOF")

// noRead fails the test if an upload is read.
type noRead struct{ t *testing.T }

func (n noRead) Read([]byte) (int, error) {
	n.t.Error("the upload was read")
	return 0, errEOF
}

// blockRead blocks an upload until release is closed.
type blockRead struct{ started, release chan struct{} }

func (b blockRead) Read([]byte) (int, error) {
	close(b.started)
	<-b.release
	return 0, errEOF
}

func TestArchiveLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Smaller limits keep the test quick: 3 KiB an archive, 10 KiB in
	// all, and a tar of one padded file is 2.5 KiB.
	e.svc = homefiles.New(homefiles.Options{Store: e.st, Recorder: e.rec, Clock: e.clock, TempDir: t.TempDir(),
		ArchiveLimit: 3 << 10, TotalLimit: 10 << 10})
	if _, err := e.svc.AddArchive(e.ctx, "u1", "big", &zeros{n: 3<<10 + 1}); !errors.Is(err, homefiles.ErrArchiveTooLarge) {
		t.Errorf("too large = %v", err)
	}
	if _, err := e.svc.AddArchive(e.ctx, "u1", "err", &zeros{}); err == nil {
		t.Error("a failing reader stored an archive")
	}
	data := makeTar(t, map[string]string{"pad": strings.Repeat("\x00", 1024)})
	for range 4 {
		if _, err := e.svc.AddArchive(e.ctx, "u1", "pad.tar", bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.AddArchive(e.ctx, "u1", "pad.tar", bytes.NewReader(data)); !errors.Is(err, homefiles.ErrArchivesFull) {
		t.Errorf("over the total = %v", err)
	}
	// A full user is refused before the upload is read.
	e.svc = homefiles.New(homefiles.Options{Store: e.st, Recorder: e.rec, Clock: e.clock, ArchiveLimit: 3 << 10,
		TotalLimit: int64(4 * len(data))})
	if _, err := e.svc.AddArchive(e.ctx, "u1", "more.tar", noRead{t}); !errors.Is(err, homefiles.ErrArchivesFull) {
		t.Errorf("full before reading = %v", err)
	}
	// One upload at a time per user, and MaxUploads in all.
	b := blockRead{started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.AddArchive(e.ctx, "u2", "slow.tar", b)
		done <- err
	}()
	<-b.started
	if _, err := e.svc.AddArchive(e.ctx, "u2", "again.tar", noRead{t}); !errors.Is(err, homefiles.ErrUploadBusy) {
		t.Errorf("a second upload = %v", err)
	}
	close(b.release)
	if err := <-done; err == nil {
		t.Error("an empty upload was stored")
	}
	held := make([]chan struct{}, 0, homefiles.MaxUploads)
	results := make(chan error, homefiles.MaxUploads)
	for i := range homefiles.MaxUploads {
		br := blockRead{started: make(chan struct{}), release: make(chan struct{})}
		held = append(held, br.release)
		go func() {
			_, err := e.svc.AddArchive(e.ctx, "u"+strconv.Itoa(10+i), "slow.tar", br)
			results <- err
		}()
		<-br.started
	}
	if _, err := e.svc.AddArchive(e.ctx, "u3", "one-more.tar", noRead{t}); !errors.Is(err, homefiles.ErrUploadBusy) {
		t.Errorf("past the server's uploads = %v", err)
	}
	for _, c := range held {
		close(c)
	}
	for range homefiles.MaxUploads {
		if err := <-results; err == nil {
			t.Error("an empty upload was stored")
		}
	}
	// An upload that can't be spooled.
	e.svc = homefiles.New(homefiles.Options{Store: e.st, Recorder: e.rec, Clock: e.clock, TempDir: "/nonexistent/dir"})
	if _, err := e.svc.AddArchive(e.ctx, "u4", "x.tar", bytes.NewReader(data)); err == nil {
		t.Error("an upload without a spool folder was stored")
	}
}

// TestArchiveChunks: an archive over a stored piece's size is stored in
// pieces and read back whole.
func TestArchiveChunks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := makeTar(t, map[string]string{"big": strings.Repeat("x", 3<<20)})
	a, err := e.svc.AddArchive(e.ctx, "u1", "big.tar", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.st.ReadDB().QueryRow(`SELECT count(*) FROM home_archive_chunks WHERE archive_id = ?`, a.ID).Scan(&n)
	if n != 4 {
		t.Errorf("pieces = %d", n)
	}
	var out bytes.Buffer
	if _, err := e.svc.CopyArchive(e.ctx, a.ID, &out); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Errorf("CopyArchive = %v", err)
	}
	if _, err := e.svc.CopyArchive(e.ctx, a.ID, failWriter{}); err == nil {
		t.Error("a failing writer took the archive")
	}
	// Deleting the archive deletes its pieces.
	if err := e.svc.DeleteArchive(e.ctx, "u1", a.ID); err != nil {
		t.Fatal(err)
	}
	_ = e.st.ReadDB().QueryRow(`SELECT count(*) FROM home_archive_chunks`).Scan(&n)
	if n != 0 {
		t.Errorf("pieces left = %d", n)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errEOF }

func TestDeleteUserTx(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: ".bashrc", Content: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AddArchive(e.ctx, "u1", "dotfiles.tar", bytes.NewReader(makeTar(t, map[string]string{"a": "b"}))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateFile(e.ctx, "u2", homeseed.File{Path: ".bashrc", Content: "y"}); err != nil {
		t.Fatal(err)
	}
	del := func() (homefiles.Deleted, error) {
		var d homefiles.Deleted
		err := e.st.Tx(t.Context(), func(tx *sql.Tx) error {
			var err error
			d, err = homefiles.DeleteUserTx(t.Context(), tx, "u1")
			return err
		})
		return d, err
	}
	if d, err := del(); err != nil || d != (homefiles.Deleted{Files: 1, Archives: 1}) {
		t.Fatalf("deleted = %+v, %v", d, err)
	}
	var chunks int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM home_archive_chunks`).Scan(&chunks); err != nil || chunks != 0 {
		t.Errorf("chunks = %d, %v", chunks, err)
	}
	if files, _ := e.svc.Files(e.ctx, "u2"); len(files) != 1 {
		t.Errorf("u2's files = %v", files)
	}
	if d, err := del(); err != nil || d != (homefiles.Deleted{}) {
		t.Errorf("again = %+v, %v", d, err)
	}
	for _, table := range []string{"home_archives", "home_files"} {
		if _, err := e.st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO away`); err != nil {
			t.Fatal(err)
		}
		if _, err := del(); err == nil {
			t.Errorf("deleted without %s", table)
		}
		if _, err := e.st.DB().Exec(`ALTER TABLE away RENAME TO ` + table); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFileSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var ie *homefiles.InputError
	// A file may hold the value of one of the user's own secret refs.
	if _, err := e.st.DB().Exec(`INSERT INTO secret_refs (id, owner_kind, owner_id, name, store, remote_path, key, target_kind,
		target, mode, created_at, updated_at) VALUES ('R1', 'user', 'u1', 'npm', 'vault', 'p', '', 'none', '', '', ?, ?)`, start, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateFile(e.ctx, "u2", homeseed.File{Path: ".npmrc", Secret: "npm"}); !errors.As(err, &ie) || ie.Field != "secret" {
		t.Errorf("another user's secret ref = %v", err)
	}
	held, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: ".npmrc", Mode: "0600", Secret: "npm"})
	if err != nil || held.Secret != "npm" || held.Seed().Secret != "npm" {
		t.Fatalf("a file that holds a secret = %+v, %v", held, err)
	}
	text, none, npm, missing := "registry=x", "", "npm", "nope"
	if held, err = e.svc.UpdateFile(e.ctx, "u1", held.ID, homefiles.Change{Content: &text}); err != nil || held.Secret != "" ||
		held.Content != text {
		t.Errorf("content replacing a secret = %+v, %v", held, err)
	}
	if held, err = e.svc.UpdateFile(e.ctx, "u1", held.ID, homefiles.Change{Secret: &npm}); err != nil || held.Secret != "npm" ||
		held.Content != "" {
		t.Errorf("a secret replacing content = %+v, %v", held, err)
	}
	if _, err := e.svc.UpdateFile(e.ctx, "u1", held.ID, homefiles.Change{Secret: &missing}); !errors.As(err, &ie) || ie.Field != "secret" {
		t.Errorf("a secret ref that isn't there = %v", err)
	}
	if held, err = e.svc.UpdateFile(e.ctx, "u1", held.ID, homefiles.Change{Secret: &none, Content: &text}); err != nil ||
		held.Secret != "" || held.Content != text {
		t.Errorf("both given = %+v, %v", held, err)
	}
	if err := e.svc.DeleteFile(e.ctx, "u1", held.ID); err != nil {
		t.Fatal(err)
	}
	details, err := e.st.DB().Query(`SELECT details FROM audit_events WHERE action = 'home_file.create'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = details.Close() }()
	for details.Next() {
		var d string
		_ = details.Scan(&d)
		if !strings.Contains(d, `"ref":"npm"`) {
			t.Errorf("the audit log doesn't name the file's ref: %s", d)
		}
	}
}
