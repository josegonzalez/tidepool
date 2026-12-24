package homefiles_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/homeseed"
)

func (e *env) exec(t *testing.T, q string) {
	t.Helper()
	if _, err := e.st.DB().Exec(q); err != nil {
		t.Fatal(err)
	}
}

// TestStoreFaults: what the store fails is an error of the package's
// methods, never one of its sentinels.
func TestStoreFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Rows that can't be read.
	e.exec(t, `INSERT INTO home_files (id, user_id, path, mode, content, created_at, updated_at)
		VALUES ('f1', 'u9', 'a', 420, '', 'garbage', 'garbage')`)
	e.exec(t, `INSERT INTO home_archives (id, user_id, name, format, size_bytes, sha256, uploaded_at)
		VALUES ('a1', 'u9', 'a.zip', 'zip', 1, 'x', 'garbage')`)
	e.exec(t, `INSERT INTO home_archive_chunks (archive_id, seq, data) VALUES ('a1', 0, 'not a blob')`)
	check := func(name string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, homefiles.ErrNotFound) {
			t.Errorf("%s = %v", name, err)
		}
	}
	_, err := e.svc.Files(e.ctx, "u9")
	check("Files", err)
	_, err = e.svc.SeedFiles(e.ctx, "u9")
	check("SeedFiles", err)
	_, err = e.svc.File(e.ctx, "u9", "f1")
	check("File", err)
	p := "b"
	_, err = e.svc.UpdateFile(e.ctx, "u9", "f1", homefiles.Change{Path: &p})
	check("UpdateFile", err)
	check("DeleteFile", e.svc.DeleteFile(e.ctx, "u9", "f1"))
	_, err = e.svc.Archives(e.ctx, "u9")
	check("Archives", err)
	check("DeleteArchive", e.svc.DeleteArchive(e.ctx, "u9", "a1"))
	_, err = e.svc.Archive(e.ctx, "u9", "a1")
	check("Archive", err)

	// Deletes the store refuses.
	f, err := e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "x"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.svc.AddArchive(e.ctx, "u1", "t.tar", bytes.NewReader(makeTar(t, map[string]string{"f": "x"})))
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `CREATE TRIGGER no_file_delete BEFORE DELETE ON home_files BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	e.exec(t, `CREATE TRIGGER no_archive_delete BEFORE DELETE ON home_archives BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	check("DeleteFile refused", e.svc.DeleteFile(e.ctx, "u1", f.ID))
	check("DeleteArchive refused", e.svc.DeleteArchive(e.ctx, "u1", a.ID))
	e.exec(t, `CREATE TRIGGER no_file_update BEFORE UPDATE ON home_files BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	p = "y"
	_, err = e.svc.UpdateFile(e.ctx, "u1", f.ID, homefiles.Change{Path: &p})
	check("UpdateFile refused", err)

	// Without an audit log nothing is stored.
	e.exec(t, `DROP TABLE audit_events`)
	_, err = e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "z"})
	check("CreateFile", err)
	_, err = e.svc.AddArchive(e.ctx, "u1", "t2.tar", bytes.NewReader(makeTar(t, map[string]string{"g": "x"})))
	check("AddArchive", err)

	// Without the tables, nothing can be listed or stored.
	e.exec(t, `DROP TABLE home_files`)
	e.exec(t, `DROP TABLE home_archives`)
	_, err = e.svc.Files(e.ctx, "u1")
	check("Files without a table", err)
	_, err = e.svc.Archives(e.ctx, "u1")
	check("Archives without a table", err)
	_, err = e.svc.CreateFile(e.ctx, "u1", homeseed.File{Path: "w"})
	check("CreateFile without a table", err)
	_, err = e.svc.AddArchive(e.ctx, "u1", "t3.tar", bytes.NewReader(makeTar(t, map[string]string{"h": "x"})))
	check("AddArchive without a table", err)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestNewAndReadFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	svc := homefiles.New(homefiles.Options{Store: e.st, Recorder: e.rec})
	if _, err := svc.AddArchive(e.ctx, "u1", "a.zip", failingReader{}); err == nil {
		t.Error("a broken upload was stored")
	}
}
