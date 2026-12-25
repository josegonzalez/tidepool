package homeseed

import (
	"strings"
	"testing"
)

func TestCheckPath(t *testing.T) {
	t.Parallel()
	good := []string{".bashrc", ".config/git/config", "a b/c", "ü/x"}
	for _, p := range good {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q) = %v", p, err)
		}
	}
	bad := []string{"", "/etc/passwd", "../x", "a/../../b", "a/..", "./a", "a//b", "a/", ".", "a\nb", "\xff",
		strings.Repeat("a", MaxNameBytes+1), strings.Repeat("a/", MaxPathBytes/2+1)}
	for _, p := range bad {
		if err := CheckPath(p); err == nil {
			t.Errorf("CheckPath(%q) = nil, want an error", p)
		}
	}
}

func TestParseMode(t *testing.T) {
	t.Parallel()
	cases := map[string]int{"": 0o644, "0644": 0o644, "600": 0o600, "0o755": 0o755, "0": 0, "0777": 0o777, "00644": 0o644}
	for in, want := range cases {
		m, err := ParseMode(in)
		if err != nil || int(m) != want {
			t.Errorf("ParseMode(%q) = %o, %v; want %o", in, m, err, want)
		}
	}
	for _, in := range []string{"4755", "1777", "rw", "0x1", "99", "-1", "07777"} {
		if _, err := ParseMode(in); err == nil {
			t.Errorf("ParseMode(%q) = nil error", in)
		}
	}
	if got := FormatMode(0o600); got != "0600" {
		t.Errorf("FormatMode = %q", got)
	}
}

func TestCheckFiles(t *testing.T) {
	t.Parallel()
	if p := CheckFiles([]File{{Path: ".bashrc", Content: "x"}, {Path: ".vimrc", Mode: "0600"}}); len(p) != 0 {
		t.Fatalf("problems = %v", p)
	}
	p := CheckFiles([]File{{Path: "/x", Mode: "9", Secret: "s", Content: "\xff"}, {Path: "a"}, {Path: "a"}})
	fields := map[string]bool{}
	for _, e := range p {
		fields[e.Field] = true
	}
	for _, f := range []string{"path", "mode", "secret", "content"} {
		if !fields[f] {
			t.Errorf("no %s problem in %v", f, p)
		}
	}
	// A file holds text or a secret ref's value, by the ref's name.
	if p := CheckFile(File{Path: ".npmrc", Secret: "npm-token"}); len(p) != 0 {
		t.Errorf("a file that holds a secret: %v", p)
	}
	for _, f := range []File{{Path: "a", Secret: "Not A Name"}, {Path: "a", Secret: "npm", Content: "x"}} {
		if p := CheckFile(f); len(p) != 1 || p[0].Field != "secret" {
			t.Errorf("%+v: %v", f, p)
		}
	}
	if p[len(p)-1].Index != 2 || !strings.Contains(p[len(p)-1].Msg, "twice") {
		t.Errorf("last problem = %+v, want the duplicate", p[len(p)-1])
	}
	many := make([]File, MaxFiles+1)
	for i := range many {
		many[i] = File{Path: "f" + strings.Repeat("x", i), Content: strings.Repeat("y", MaxFileBytes)}
	}
	p = CheckFiles(many)
	var list int
	for _, e := range p {
		if e.Index == -1 {
			list++
		}
	}
	if list != 2 {
		t.Errorf("list problems = %d, want 2 (count and size): %v", list, p)
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	v := Vars{Username: "ana", Email: "a@x", ServerName: "otter", ServerRegion: "nyc3", TemplateName: "go", URL: "https://t"}
	got := Render("{{user.username}} {{ user.name }} {{user.email}} {{server.name}} {{server.region}} {{template.name}} "+
		"{{tidepool.url}} {{other}} {{ .Go }}", v)
	want := "ana ana a@x otter nyc3 go https://t {{other}} {{ .Go }}"
	if got != want {
		t.Errorf("Render = %q, want %q", got, want)
	}
	v.Name = "Ana B"
	if got := Render("{{user.name}}", v); got != "Ana B" {
		t.Errorf("Render name = %q", got)
	}
	if got := Render("[{{user.email}}]", Vars{}); got != "[]" {
		t.Errorf("Render empty = %q", got)
	}
}

func TestCheckArchiveName(t *testing.T) {
	t.Parallel()
	if err := CheckArchiveName("dotfiles.tar.gz"); err != nil {
		t.Error(err)
	}
	for _, n := range []string{"", "a/b", `a\b`, "a\x00", strings.Repeat("a", MaxArchiveName+1)} {
		if CheckArchiveName(n) == nil {
			t.Errorf("CheckArchiveName(%q) = nil", n)
		}
	}
}
