package recording

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// fuzzConversations are valid transfers, for the parsers' fuzz tests to
// change.
func fuzzConversations() []struct {
	command string
	steps   []step
} {
	return []struct {
		command string
		steps   []step
	}{
		{"sftp", []step{sftpHello, sftpWelcome, sOpen(1, "/up/a.txt", fWrite), sHandle(1, "h1"),
			sWrite(2, "h1", 0, "hello"), sStatus(2, 0, "Success"), sClose(3, "h1"), sStatus(3, 0, ""),
			sOpen(4, "b", fRead), sHandle(4, "h2"), sRead(5, "h2", 0, 9), sData(5, "abc"), sRead(6, "h2", 3, 9),
			sStatus(6, sftpEOF, ""), sClose(7, "h2"), sStatus(7, 0, ""), sOpen(8, "/x", fRead), sStatus(8, 2, "nope")}},
		{"scp -r -f /srv", scpSteps(cls("\x00"), svs("D0755 0 srv\n"), cls("\x00"), scpFileSteps(false, "a", "abc"),
			svs("T1 0 1 0\n"), cls("\x00"), scpFileSteps(false, "b", ""), svs("\x01scp: c: denied\n"), svs("E\n"), cls("\x00"))},
		{"scp -t /tmp", scpSteps(svs("\x00"), scpFileSteps(true, "a", "hello"), cls("C0644 1 b\n"),
			svs("\x01scp: /tmp/b: denied\n"), cls("C0644 2 c\n"), svs("\x00"), cls("ab\x00"), svs("\x02fatal\n"))},
	}
}

// checkParser checks what holds for a parser whatever it was fed: no
// more files than MaxFiles, buffers within their bounds, and outcomes
// and directions it knows.
func checkParser(t *testing.T, p fileParser) {
	t.Helper()
	l := p.log()
	if len(l.files) > MaxFiles {
		t.Fatalf("%d files", len(l.files))
	}
	switch q := p.(type) {
	case *sftpParser:
		if len(q.in.body) > sftpKeep || len(q.out.body) > sftpKeep || len(q.pending) > sftpMaxPending ||
			len(q.handles) > sftpMaxHandles {
			t.Fatalf("sftp buffers: %d %d %d %d", len(q.in.body), len(q.out.body), len(q.pending), len(q.handles))
		}
	case *scpParser:
		if len(q.line) > scpMaxLine || len(q.ack) > scpMaxLine || len(q.dirs) > scpMaxDepth {
			t.Fatalf("scp buffers: %d %d %d", len(q.line), len(q.ack), len(q.dirs))
		}
	}
	for _, f := range l.list() {
		if f.Outcome != OutcomeComplete && f.Outcome != OutcomePartial && f.Outcome != OutcomeFailed && f.Outcome != OutcomeUnknown ||
			f.Direction != DirUpload && f.Direction != DirDownload || f.Transferred < 0 || f.Size < 0 ||
			len(f.Path) > maxPath || len(f.Error) > maxFileError {
			t.Fatalf("file %+v", f)
		}
	}
}

// Valid transfers changed a byte at a time, cut short, and fed in random
// chunks never make a parser fail its bounds.
func TestParsersTakeAnything(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	for _, conv := range fuzzConversations() {
		var total int
		for _, st := range conv.steps {
			total += len(st.data)
		}
		for range 300 {
			steps := make([]step, len(conv.steps))
			for i, st := range conv.steps {
				steps[i] = step{st.from, bytes.Clone(st.data)}
			}
			// Change a byte, drop a step's end, or both.
			i := rng.IntN(len(steps))
			if d := steps[i].data; len(d) > 0 {
				switch rng.IntN(3) {
				case 0:
					d[rng.IntN(len(d))] = byte(rng.IntN(256))
				case 1:
					steps[i].data = d[:rng.IntN(len(d))]
				default:
					d[rng.IntN(len(d))] ^= 0xff
					steps = steps[:i+1]
				}
			}
			p := newFileParser(fileTransfer(kindOf(conv.command), conv.command, false), conv.command)
			feed(p, steps, 1+rng.IntN(total))
			checkParser(t, p)
		}
	}
}

func kindOf(command string) string {
	if command == "sftp" {
		return KindSFTP
	}
	return KindExec
}

func FuzzSFTPParser(f *testing.F) {
	for _, conv := range fuzzConversations()[:1] {
		var in, out []byte
		for _, st := range conv.steps {
			if st.from == 'c' {
				in = append(in, st.data...)
			} else {
				out = append(out, st.data...)
			}
		}
		f.Add(in, out)
	}
	f.Fuzz(func(t *testing.T, in, out []byte) {
		p := newSFTPParser()
		p.input(in)
		p.output(out)
		checkParser(t, p)
	})
}

func FuzzSCPParser(f *testing.F) {
	f.Add([]byte("C0644 5 a\nhello\x00"), []byte("\x00\x00\x00"), true)
	f.Add([]byte("\x00\x00\x00"), []byte("D0755 0 d\nC0644 1 a\nx\x00E\n"), false)
	f.Fuzz(func(t *testing.T, in, out []byte, up bool) {
		cmd := "scp -r -f d"
		if up {
			cmd = "scp -r -t d"
		}
		p := newSCPParser(cmd)
		// The receiver's answers and the sender's messages interleave
		// a byte at a time.
		for i := 0; i < max(len(in), len(out)); i++ {
			if i < len(in) {
				p.input(in[i : i+1])
			}
			if i < len(out) {
				p.output(out[i : i+1])
			}
		}
		checkParser(t, p)
	})
}
