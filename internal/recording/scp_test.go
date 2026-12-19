package recording

import (
	"fmt"
	"strings"
	"testing"
)

// scpSteps joins steps and lists of steps.
func scpSteps(parts ...any) []step {
	var out []step
	for _, p := range parts {
		switch v := p.(type) {
		case step:
			out = append(out, v)
		case []step:
			out = append(out, v...)
		}
	}
	return out
}

func TestSCPParser(t *testing.T) {
	t.Parallel()
	upReady, downReady := svs("\x00"), cls("\x00")
	for name, tc := range map[string]struct {
		command    string
		steps      []step
		want       string
		incomplete bool
	}{
		"upload into a folder": {command: "scp -t /tmp", steps: scpSteps(upReady, scpFileSteps(true, "a.txt", "hello")),
			want: "upload /tmp/a.txt 5/5 complete"},
		"upload to its name": {command: "scp -t /tmp/a.txt", steps: scpSteps(upReady, scpFileSteps(true, "a.txt", "hi")),
			want: "upload /tmp/a.txt 2/2 complete"},
		"upload home": {command: "scp -t .", steps: scpSteps(upReady, scpFileSteps(true, "a", "")),
			want: "upload a 0/0 complete"},
		"upload several": {command: "scp -v -p -d -t -- -dir", steps: scpSteps(upReady,
			cls("T1700000000 0 1700000000 0\n"), svs("\x00"), scpFileSteps(true, "-dir", "1"), scpFileSteps(true, "b", "22")),
			want: "upload -dir/-dir 1/1 complete; upload -dir/b 2/2 complete"},
		"download": {command: "scp -f notes.txt", steps: scpSteps(downReady, scpFileSteps(false, "notes.txt", "hello")),
			want: "download notes.txt 5/5 complete"},
		"download a path": {command: "scp -f /var/log/", steps: scpSteps(downReady, scpFileSteps(false, "log", "x")),
			want: "download /var/log 1/1 complete"},
		// Recursive copies walk folders with D and E lines.
		"download recursively": {command: "scp -r -f /srv/site", steps: scpSteps(downReady,
			svs("D0755 0 site\n"), cls("\x00"),
			scpFileSteps(false, "index.html", "<html>"),
			svs("T1 0 1 0\n"), cls("\x00"), svs("D0700 0 img\n"), cls("\x00"),
			scpFileSteps(false, "a.png", "PNG"),
			svs("E\n"), cls("\x00"),
			scpFileSteps(false, "z.css", ""),
			svs("E\n"), cls("\x00")),
			want: "download /srv/site/index.html 6/6 complete; download /srv/site/img/a.png 3/3 complete; " +
				"download /srv/site/z.css 0/0 complete"},
		"upload recursively": {command: "scp -r -t /home/ana", steps: scpSteps(upReady,
			cls("D0755 0 proj\n"), svs("\x00"), scpFileSteps(true, "go.mod", "module x"),
			cls("E\n"), svs("\x00")),
			want: "upload /home/ana/proj/go.mod 8/8 complete"},
		"upload a folder to its name": {command: "scp -r -t /home/ana/proj", steps: scpSteps(upReady,
			cls("D0755 0 proj\n"), svs("\x00"), scpFileSteps(true, "go.mod", "m"), cls("E\n"), svs("\x00")),
			want: "upload /home/ana/proj/go.mod 1/1 complete"},
		// The receiver refuses a file: no contents follow.
		"refused": {command: "scp -t /ro", steps: scpSteps(upReady,
			cls("C0644 3 a\n"), svs("\x01scp: /ro/a: Read-only file system\n"),
			scpFileSteps(true, "b", "ok")),
			want: "upload /ro/a 0/3 failed (scp: /ro/a: Read-only file system); upload /ro/b 2/2 complete"},
		"refused folder": {command: "scp -r -t /ro", steps: scpSteps(upReady,
			cls("D0755 0 d\n"), svs("\x01scp: /ro/d: Permission denied\n"), scpFileSteps(true, "b", "")),
			want: "upload /ro/b 0/0 complete"},
		// The receiver fails writing a file it took.
		"write fails": {command: "scp -t /full", steps: scpSteps(upReady,
			cls("C0644 3 a\n"), svs("\x00"), cls("abc\x00"), svs("\x01scp: /full/a: No space left on device\n")),
			want: "upload /full/a 3/3 failed (scp: /full/a: No space left on device)"},
		// The sender fails reading the file it sends.
		"read fails": {command: "scp -f big", steps: scpSteps(downReady,
			svs("C0644 3 big\n"), cls("\x00"), svs("abc\x01scp: big: Input/output error\n"), cls("\x00")),
			want: "download big 3/3 failed (scp: big: Input/output error)"},
		"missing": {command: "scp -f /nope", steps: scpSteps(downReady, svs("\x01scp: /nope: No such file or directory\n")),
			want: "download /nope 0/0 failed (scp: /nope: No such file or directory)"},
		"missing in a folder": {command: "scp -r -f d", steps: scpSteps(downReady, svs("D0755 0 d\n"), cls("\x00"),
			svs("\x01scp: d/x: Permission denied\n"), svs("E\n"), cls("\x00")),
			want: "download d 0/0 failed (scp: d/x: Permission denied)"},
		// A client's own errors are about the user's files.
		"client error": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("\x01scp: local: No such file\n"),
			scpFileSteps(true, "b", "x")),
			want: "upload /tmp/b 1/1 complete"},
		"fatal": {command: "scp -d -t /notadir", steps: scpSteps(svs("\x02scp: /notadir: Not a directory\n"))},
		// The session ends partway.
		"partial contents": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 10 a\n"), svs("\x00"), cls("abcd")),
			want: "upload /tmp/a 4/10 partial"},
		"partial unacknowledged": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 1 a\n"), svs("\x00"), cls("a\x00")),
			want: "upload /tmp/a 1/1 partial"},
		// Streams that aren't scp.
		"sender first": {command: "scp -t /tmp", steps: scpSteps(cls("C0644 1 a\n")), incomplete: true},
		"sender ahead": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 1 a\nx")),
			want: "upload /tmp/a 0/1 unknown", incomplete: true},
		"empty line": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("\n")), incomplete: true},
		"bad line":   {command: "scp -t /tmp", steps: scpSteps(upReady, cls("$ id\n")), incomplete: true},
		"slash name": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 1 ../a\n")), incomplete: true},
		"dot dir":    {command: "scp -t /tmp", steps: scpSteps(upReady, cls("D0755 0 ..\n")), incomplete: true},
		"huge size":  {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 9999999999999999999 a\n")), incomplete: true},
		"stray end":  {command: "scp -t /tmp", steps: scpSteps(upReady, cls("E\n")), incomplete: true},
		"bad time":   {command: "scp -t /tmp", steps: scpSteps(upReady, cls("T1 x\n")), incomplete: true},
		"long line":  {command: "scp -t /tmp", steps: scpSteps(upReady, cls(strings.Repeat("C", scpMaxLine+1)+"\n")), incomplete: true},
		// Error lines are cut, however long.
		"long answer": {command: "scp -t /tmp", steps: scpSteps(upReady, svs("\x01"+strings.Repeat("e", scpMaxLine+1)+"\n"),
			scpFileSteps(true, "a", "")), want: "upload /tmp/a 0/0 complete"},
		"long error": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("\x01"+strings.Repeat("e", scpMaxLine+1)+"\n"),
			scpFileSteps(true, "a", "")), want: "upload /tmp/a 0/0 complete"},
		"bad answer": {command: "scp -t /tmp", steps: scpSteps(svs("$ ")), incomplete: true},
		"unasked":    {command: "scp -t /tmp", steps: scpSteps(upReady, svs("\x00")), incomplete: true},
		"unasked error": {command: "scp -t /tmp", steps: scpSteps(upReady, svs("\x01scp: giving up\n"), scpFileSteps(true, "a", "")),
			want: "upload /tmp/a 0/0 complete"},
		"bad status": {command: "scp -t /tmp", steps: scpSteps(upReady, cls("C0644 1 a\n"), svs("\x00"), cls("a$")),
			want: "upload /tmp/a 1/1 unknown", incomplete: true},
	} {
		for _, n := range []int{0, 1, 3} {
			p := newSCPParser(tc.command)
			got := filesString(feed(p, tc.steps, n))
			l := p.log()
			if got != tc.want || l.incomplete != tc.incomplete || l.violated != tc.incomplete {
				t.Errorf("%s (chunks of %d): %q, incomplete %v, violated %v", name, n, got, l.incomplete, l.violated)
			}
		}
	}
}

// Folders nest at most scpMaxDepth deep.
func TestSCPParserDepth(t *testing.T) {
	t.Parallel()
	steps := []step{cls("\x00")}
	for range scpMaxDepth + 1 {
		steps = append(steps, svs("D0755 0 d\n"), cls("\x00"))
	}
	steps = append(steps, scpFileSteps(false, "f", "x")...)
	for range scpMaxDepth + 1 {
		steps = append(steps, svs("E\n"), cls("\x00"))
	}
	steps = append(steps, scpFileSteps(false, "g", "y")...)
	p := newSCPParser("scp -r -f d")
	files := filesString(feed(p, steps, 0))
	want := "download " + strings.Repeat("d/", scpMaxDepth) + "f 1/1 complete; download g 1/1 complete"
	if !p.log().incomplete || p.log().violated || files != want {
		t.Errorf("folders nested too deep: incomplete %v, violated %v, files %q", p.log().incomplete, p.log().violated, files)
	}
	// Past the limit, a stream that stops being scp is still caught.
	feed(p, []step{svs("$ id\n")}, 0)
	if !p.log().violated {
		t.Error("a stream past the limit wasn't checked")
	}
}

// A session lists MaxFiles files and counts the rest; paths are cut.
func TestFileListCap(t *testing.T) {
	t.Parallel()
	steps := []step{svs("\x00")}
	for i := range MaxFiles + 5 {
		steps = append(steps, scpFileSteps(true, fmt.Sprintf("f%d", i), "x")...)
	}
	p := newSCPParser("scp -t /tmp")
	files := feed(p, steps, 0)
	if len(files) != MaxFiles || p.log().omitted != 5 || p.log().incomplete || files[MaxFiles-1].Path != "/tmp/f999" {
		t.Errorf("%d files, %d omitted, incomplete %v", len(files), p.log().omitted, p.log().incomplete)
	}

	p = newSCPParser("scp -t /tmp")
	long := strings.Repeat("é", maxPath)
	files = feed(p, scpSteps(svs("\x00"), cls("C0644 1 "+long+"\n"), svs("\x01"+strings.Repeat("e", 1000)+"\n")), 0)
	if len(files) != 1 || len(files[0].Path) > maxPath || len(files[0].Error) != maxFileError {
		t.Errorf("files %d, path %d bytes, error %d bytes", len(files), len(files[0].Path), len(files[0].Error))
	}
	if newFileParser(transferRsync, "rsync --server . /x") != nil {
		t.Error("rsync files are parsed")
	}
}
