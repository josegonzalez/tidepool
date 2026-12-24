package homecreds

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
)

type harness struct {
	st  *store.Store
	svc *Service
	log *bytes.Buffer
	key []byte
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st := storetest.New(t)
	fake := clock.NewFake(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))
	key := bytes.Repeat([]byte{7}, providers.EnvKeySize)
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	svc := New(Options{Store: st, Recorder: audit.New(audit.Options{Store: st, Clock: fake}), Key: key, Clock: fake, Logger: log})
	ctx := context.Background()
	for _, u := range []struct{ id, name string }{{"u1", "jose"}, {"u2", "bob"}} {
		if _, err := st.DB().ExecContext(ctx, `INSERT INTO users (id, username, role, source, uid, gid, created_at)
			VALUES (?, ?, 'developer', 'builtin', ?, ?, ?)`, u.id, u.name, 10000+len(u.name), 10000+len(u.name), fake.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return &harness{st: st, svc: svc, log: &buf, key: key}
}

func TestSetListValuesUnset(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "admin", Name: "root"})
	keytab := []byte{0x05, 0x02, 0x00, 0xff}
	if err := h.svc.Set(ctx, "u1", "keytab", keytab); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Set(ctx, "u1", "keytab", append(keytab, 1)); err != nil {
		t.Fatalf("replacing: %v", err)
	}
	list, err := h.svc.List(ctx, "u1")
	if err != nil || len(list) != 1 || list[0].Name != "keytab" || list[0].SetBy != "root" || list[0].SetAt.IsZero() {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if list, err := h.svc.List(ctx, "u2"); err != nil || len(list) != 0 {
		t.Errorf("another user's = %+v, %v", list, err)
	}
	// The value is sealed at rest.
	var stored string
	if err := h.st.DB().QueryRowContext(ctx, `SELECT value FROM home_credentials`).Scan(&stored); err != nil ||
		!strings.HasPrefix(stored, "v1:") {
		t.Fatalf("stored = %q, %v", stored, err)
	}
	vals, err := h.svc.Values(ctx, "u1", []string{"keytab", "other"})
	if err != nil || len(vals) != 1 || !bytes.Equal(vals["keytab"], append(keytab, 1)) {
		t.Fatalf("values = %v, %v", vals, err)
	}
	// Another user's values are their own, and a value moved to another
	// user doesn't open.
	if vals, err := h.svc.Values(ctx, "u2", []string{"keytab"}); err != nil || len(vals) != 0 {
		t.Errorf("u2 = %v, %v", vals, err)
	}
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO home_credentials (user_id, name, value, set_at) VALUES ('u2', 'keytab', ?, ?)`,
		stored, time.Now()); err != nil {
		t.Fatal(err)
	}
	if vals, err := h.svc.Values(ctx, "u2", []string{"keytab"}); err != nil || len(vals) != 0 ||
		!strings.Contains(h.log.String(), "name=keytab") {
		t.Errorf("moved = %v, %v; log %q", vals, err, h.log.String())
	}
	if err := h.svc.Unset(ctx, "u1", "keytab"); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Unset(ctx, "u1", "keytab"); !errors.Is(err, ErrNotSet) {
		t.Errorf("unset twice = %v", err)
	}
	// The audit log names the credential, never its value.
	rows, err := h.st.DB().QueryContext(ctx, `SELECT action, target_name, coalesce(details, '') FROM audit_events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var action, target, details string
		if err := rows.Scan(&action, &target, &details); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(details, `"name":"keytab"`) || strings.Contains(details, stored) {
			t.Errorf("details = %s", details)
		}
		got = append(got, action+" "+target)
	}
	if strings.Join(got, ",") != "home_credential.set jose,home_credential.set jose,home_credential.unset jose" {
		t.Errorf("audit = %v", got)
	}
}

func TestInputErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	var ie *InputError
	for name, err := range map[string]error{
		"bad name":   h.svc.Set(ctx, "u1", "Key-Tab", []byte("x")),
		"empty":      h.svc.Set(ctx, "u1", "keytab", nil),
		"too big":    h.svc.Set(ctx, "u1", "keytab", make([]byte, MaxValue+1)),
		"unset name": h.svc.Unset(ctx, "u1", "Bad"),
		"check name": CheckName(""),
	} {
		if !errors.As(err, &ie) || ie.Error() == "" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := h.svc.Set(ctx, "nobody", "keytab", []byte("x")); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("unknown user set = %v", err)
	}
	if err := h.svc.Unset(ctx, "nobody", "keytab"); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("unknown user unset = %v", err)
	}
}

func TestDeleteUserTx(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	for _, u := range []string{"u1", "u2"} {
		if err := h.svc.Set(ctx, u, "keytab", []byte("k")); err != nil {
			t.Fatal(err)
		}
	}
	var names []string
	if err := h.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		names, err = DeleteUserTx(ctx, tx, "u1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "keytab" {
		t.Errorf("names = %v", names)
	}
	if err := h.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		names, err = DeleteUserTx(ctx, tx, "u1")
		return err
	}); err != nil || names != nil {
		t.Errorf("again = %v, %v", names, err)
	}
	if l, _ := h.svc.List(ctx, "u1"); len(l) != 0 {
		t.Errorf("u1 = %v", l)
	}
	if l, _ := h.svc.List(ctx, "u2"); len(l) != 1 {
		t.Errorf("u2 = %v", l)
	}
}

func TestStoreErrors(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	if err := h.svc.Set(ctx, "u1", "keytab", []byte("k")); err != nil {
		t.Fatal(err)
	}
	_ = h.st.Close()
	if _, err := h.svc.List(ctx, "u1"); err == nil {
		t.Error("list on a closed store succeeded")
	}
	if _, err := h.svc.Values(ctx, "u1", []string{"keytab"}); err == nil {
		t.Error("values on a closed store succeeded")
	}
	if err := h.svc.Set(ctx, "u1", "keytab", []byte("k")); err == nil {
		t.Error("set on a closed store succeeded")
	}
	if err := h.svc.Unset(ctx, "u1", "keytab"); err == nil {
		t.Error("unset on a closed store succeeded")
	}
}

func TestNewChecksTheKey(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("a short key didn't panic")
		}
	}()
	New(Options{Key: []byte("short")})
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	s := New(Options{Key: make([]byte, providers.EnvKeySize)})
	if s.clock == nil || s.log == nil {
		t.Error("defaults unset")
	}
}

func TestOverview(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	if err := h.svc.Set(ctx, "u1", "old", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Set(ctx, "u1", "keytab", []byte("x")); err != nil {
		t.Fatal(err)
	}
	network := func(name string, creds ...string) templates.Template {
		var tpl templates.Template
		tpl.Name = name
		tpl.Settings.Home.Mode = "network"
		tpl.Settings.HomeNetwork.Credentials = creds
		return tpl
	}
	block := network("block", "ignored")
	block.Settings.Home.Mode = "block"
	got, err := h.svc.Overview(ctx, "u1", []templates.Template{network("nfs", "keytab"), network("jfs", "meta_url", "meta_password"),
		network("nfs2", "keytab", "keytab"), block})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range got {
		lines = append(lines, fmt.Sprintf("%s %v %v", e.Name, e.Set, e.Templates))
	}
	want := "keytab true [nfs nfs2],meta_password false [jfs],meta_url false [jfs],old true []"
	if strings.Join(lines, ",") != want {
		t.Errorf("overview = %q", lines)
	}
	if _, err := h.svc.Overview(ctx, "nobody", nil); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("unknown = %v", err)
	}
	_ = h.st.Close()
	if _, err := h.svc.Overview(ctx, "u1", nil); err == nil {
		t.Error("closed store")
	}
}

// TestSetWithinTheTemplatesLimit: a value that would put the user's
// values of one template's credentials over the limit is refused.
func TestSetWithinTheTemplatesLimit(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var tpl templates.Template
	tpl.Name = "nfs"
	tpl.Settings.HomeNetwork.Credentials = []string{"a", "b", "c", "d", "e"}
	fail := false
	h.svc.templates = func(context.Context) ([]templates.Template, error) {
		if fail {
			return nil, errors.New("no templates")
		}
		return []templates.Template{tpl}, nil
	}
	ctx := context.Background()
	full := bytes.Repeat([]byte{1}, MaxValue)
	for _, n := range []string{"a", "b", "c", "d"} {
		if err := h.svc.Set(ctx, "u1", n, full); err != nil {
			t.Fatal(err)
		}
	}
	var ie *InputError
	if err := h.svc.Set(ctx, "u1", "e", []byte("x")); !errors.As(err, &ie) || !strings.Contains(ie.Msg, "template nfs") {
		t.Errorf("over the limit = %v", err)
	}
	// Replacing a value counts its new size; a name no template has, and
	// another user, aren't held back.
	if err := h.svc.Set(ctx, "u1", "a", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Set(ctx, "u1", "e", full[:MaxValue-1]); err != nil {
		t.Errorf("within the limit = %v", err)
	}
	if err := h.svc.Set(ctx, "u1", "other", full); err != nil {
		t.Errorf("other name = %v", err)
	}
	fail = true
	if err := h.svc.Set(ctx, "u2", "a", full); err == nil {
		t.Error("set without the templates")
	}
}

// TestWriteFaults: writes the database refuses, and rows it can't read,
// are errors.
func TestWriteFaults(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := h.st.DB().ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.svc.Set(ctx, "u1", "keytab", []byte("k")); err != nil {
		t.Fatal(err)
	}
	exec(`CREATE TRIGGER fault BEFORE DELETE ON home_credentials BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if err := h.svc.Unset(ctx, "u1", "keytab"); err == nil {
		t.Error("unset without deleting")
	}
	exec(`DROP TRIGGER fault`)
	exec(`CREATE TRIGGER fault BEFORE INSERT ON home_credentials BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if err := h.svc.Set(ctx, "u1", "realm", []byte("r")); err == nil {
		t.Error("set without inserting")
	}
	exec(`DROP TRIGGER fault`)
	// A row whose size or time isn't one.
	exec(`INSERT INTO home_credentials (user_id, name, value, set_at, size) VALUES ('u2', 'bad', 'x', 'never', 'big')`)
	if _, err := h.svc.List(ctx, "u2"); err == nil {
		t.Error("listed a row that doesn't read")
	}
	if err := h.svc.Set(ctx, "u2", "keytab", []byte("k")); err == nil {
		t.Error("set beside a size that doesn't read")
	}
	exec(`ALTER TABLE home_credentials RENAME COLUMN size TO size_away`)
	if err := h.svc.Set(ctx, "u1", "keytab", []byte("k")); err == nil {
		t.Error("set without the sizes")
	}
}
