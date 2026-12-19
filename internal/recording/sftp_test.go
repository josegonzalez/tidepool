package recording

import (
	"strings"
	"testing"
)

func TestSFTPParser(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("x", sftpKeep+100)
	for name, tc := range map[string]struct {
		steps      []step
		want       string
		incomplete bool
	}{
		"upload": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/up/a.txt", fWrite), sHandle(1, "h1"),
			sWrite(2, "h1", 0, "hello"), sStatus(2, 0, "Success"),
			sWrite(3, "h1", 5, "!!!"), sStatus(3, 0, "Success"),
			sClose(4, "h1"), sStatus(4, 0, "Success"),
		}, want: "upload /up/a.txt 8/8 complete"},
		"download": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "notes.txt", fRead), sHandle(1, "h"),
			sRead(2, "h", 0, 32768), sData(2, "hello"),
			sRead(3, "h", 5, 32768), sStatus(3, sftpEOF, "End of file"),
			sClose(4, "h"), sStatus(4, 0, ""),
		}, want: "download notes.txt 5/5 complete"},
		// A large write is counted, though only its start is kept.
		"large write": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "big", fWrite), sHandle(1, "h"),
			sWrite(2, "h", 0, big), sStatus(2, 0, ""),
			sClose(3, "h"), sStatus(3, 0, ""),
		}, want: "upload big 8292/8292 complete"},
		// Requests in flight together, answered out of order, over two
		// files, listed in the order they opened.
		"pipelined": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/a", fRead), sOpen(2, "/b", fWrite), sHandle(2, "B"), sHandle(1, "A"),
			sRead(3, "A", 0, 4), sWrite(4, "B", 0, "1234"), sRead(5, "A", 4, 4), sWrite(6, "B", 4, "56"),
			sStatus(6, 0, ""), sData(5, "efgh"), sStatus(4, 0, ""), sData(3, "abcd"),
			sRead(7, "A", 8, 4), sStatus(7, sftpEOF, ""), sClose(8, "A"), sClose(9, "B"), sStatus(9, 0, ""), sStatus(8, 0, ""),
		}, want: "upload /b 6/6 complete; download /a 8/8 complete"},
		// A resumed download starts past 0: its size is where it ends.
		"resumed": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "r", fRead), sHandle(1, "h"), sRead(2, "h", 100, 10), sData(2, "0123456789"),
			sRead(3, "h", 110, 10), sStatus(3, sftpEOF, ""), sClose(4, "h"), sStatus(4, 0, ""),
		}, want: "download r 10/110 complete"},
		"read in part": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/etc/hosts", fRead), sHandle(1, "h"), sRead(2, "h", 0, 4), sData(2, "abcd"),
			sClose(3, "h"), sStatus(3, 0, ""),
		}, want: "download /etc/hosts 4/4 partial"},
		"opened and closed": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/r", fRead), sHandle(1, "h"), sClose(2, "h"), sStatus(2, 0, ""),
			sOpen(3, "/empty", fWrite), sHandle(3, "h"), sClose(4, "h"), sStatus(4, 0, ""),
		}, want: "download /r 0/0 partial; upload /empty 0/0 complete"},
		"open fails": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/nope", fRead), sStatus(1, 2, "No such file"),
			sOpen(2, "/root/x", fWrite), sStatus(2, 3, ""),
			sOpen(3, "/odd", fRead), sStatus(3, 99, ""),
		}, want: "download /nope 0/0 failed (No such file); upload /root/x 0/0 failed (permission denied); download /odd 0/0 failed (status 99)"},
		"write fails": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/full", fWrite), sHandle(1, "h"),
			sWrite(2, "h", 0, "abc"), sStatus(2, 4, "No space left on device"),
			sWrite(3, "h", 3, "def"), sStatus(3, 4, "again"),
			sClose(4, "h"), sStatus(4, 0, ""),
		}, want: "upload /full 6/6 failed (No space left on device)"},
		"read fails": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/r", fRead), sHandle(1, "h"), sRead(2, "h", 0, 4), sStatus(2, 4, "I/O error"),
		}, want: "download /r 0/0 failed (I/O error)"},
		"close fails": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/c", fWrite), sHandle(1, "h"), sWrite(2, "h", 0, "x"), sStatus(2, 0, ""),
			sClose(3, "h"), sStatus(3, 4, "Failure"),
		}, want: "upload /c 1/1 failed (Failure)"},
		// The session ends with a file open, or an answer missing.
		"partial": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/p", fWrite), sHandle(1, "h"), sWrite(2, "h", 0, "abc"), sOpen(3, "/q", fRead),
		}, want: "upload /p 3/3 partial"},
		// A server reuses a handle it closed; a handle the client
		// hasn't closed, reused, ends the file it named.
		"handle reused": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/a", fWrite), sHandle(1, "h"), sOpen(2, "/b", fWrite), sHandle(2, "h"),
			sClose(3, "h"), sStatus(3, 0, ""),
		}, want: "upload /a 0/0 complete; upload /b 0/0 complete"},
		// What isn't a file is passed over: directories, stat, answers
		// to requests not tracked, operations on unknown handles.
		"other requests": {steps: []step{sftpHello, sftpWelcome,
			cl(pkt(11, u32(1), str("/"))), sHandle(1, "d"), cl(pkt(12, u32(2), str("d"))), sv(pkt(104, u32(2), u32(0))),
			sRead(3, "nope", 0, 1), sWrite(4, "nope", 0, "x"), sClose(5, "nope"), sStatus(5, 0, ""),
			sv(pkt(sftpData, u32(77), str("x"))), cl(pkt(17, u32(6), str("."))), sv(pkt(104, u32(6), u32(0))),
		}},
		// Version 6 data may end with an end-of-file flag; version 2
		// statuses have no message.
		// An empty file is read to its end by its first read.
		"empty download": {steps: []step{sftpHello, sftpWelcome,
			sOpen(1, "/e", fRead), sHandle(1, "h"), sRead(2, "h", 0, 8), sStatus(2, sftpEOF, ""), sClose(3, "h"), sStatus(3, 0, ""),
		}, want: "download /e 0/0 complete"},
		"other versions": {steps: []step{cl(pkt(sftpInit, u32(6))), sv(pkt(sftpVersion, u32(6))),
			sOpen(1, "/v6", fRead), sHandle(1, "h"), sRead(2, "h", 0, 8), sv(pkt(sftpData, u32(2), str("abc"), u8(1))),
			sRead(3, "h", 3, 8), sv(pkt(sftpStatus, u32(3), u32(sftpEOF))), sClose(4, "h"), sv(pkt(sftpStatus, u32(4), u32(0))),
		}, want: "download /v6 3/3 complete"},
		// The stream stops making sense: the list is incomplete, and
		// what was open has an unknown outcome.
		"not init":    {steps: []step{cl(pkt(sftpOpen, u32(1))), sftpWelcome}, incomplete: true},
		"not version": {steps: []step{sftpHello, sStatus(1, 0, "")}, incomplete: true},
		"zero length": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fWrite), sHandle(1, "h"), cl(u32(0))},
			want: "upload /a 0/0 unknown", incomplete: true},
		"huge length":   {steps: []step{sftpHello, sftpWelcome, sv(u32(sftpMaxPacket+1), []byte{sftpStatus})}, incomplete: true},
		"not a request": {steps: []step{sftpHello, sftpWelcome, cl(pkt(99, u32(1)))}, incomplete: true},
		"not an answer": {steps: []step{sftpHello, sftpWelcome, sv(pkt('o', u32(1)))}, incomplete: true},
		"init again":    {steps: []step{sftpHello, sftpWelcome, sftpHello}, incomplete: true},
		"version again": {steps: []step{sftpHello, sftpWelcome, sftpWelcome}, incomplete: true},
		// Text read as a length is longer than any packet, whatever
		// its fifth byte.
		"shell output": {steps: []step{sftpHello, sftpWelcome, svs("/home/user\n")}, incomplete: true},
		"shell input":  {steps: []step{sftpHello, sftpWelcome, cls("true\n")}, incomplete: true},
		"short open":   {steps: []step{sftpHello, sftpWelcome, cl(pkt(sftpOpen, u32(1), str("/a")))}, incomplete: true},
		"short read":   {steps: []step{sftpHello, sftpWelcome, cl(pkt(sftpRead, u32(1), str("h")))}, incomplete: true},
		"short close":  {steps: []step{sftpHello, sftpWelcome, cl(pkt(sftpClose, u32(1), u32(9)))}, incomplete: true},
		"offset too far": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fWrite), sHandle(1, "h"),
			sWrite(2, "h", maxOffset+1, "x")}, want: "upload /a 0/0 unknown", incomplete: true},
		"write past its packet": {steps: []step{sftpHello, sftpWelcome,
			cl(pkt(sftpWrite, u32(1), str("h"), u64(0), u32(100), []byte("x")))}, incomplete: true},
		"data past its packet": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fRead), sHandle(1, "h"),
			sRead(2, "h", 0, 9), sv(pkt(sftpData, u32(2), u32(100)))}, want: "download /a 0/0 unknown", incomplete: true},
		"data for a write": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fWrite), sHandle(1, "h"),
			sWrite(2, "h", 0, "x"), sData(2, "x")}, want: "upload /a 1/1 unknown", incomplete: true},
		"handle for a read": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fRead), sHandle(1, "h"),
			sRead(2, "h", 0, 1), sHandle(2, "x")}, want: "download /a 0/0 unknown", incomplete: true},
		"handle too long": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fRead),
			sHandle(1, strings.Repeat("h", sftpMaxHandle+1))}, incomplete: true},
		"no id": {steps: []step{sftpHello, sftpWelcome, sv(pkt(sftpStatus, u8(1)))}, incomplete: true},
		"short status": {steps: []step{sftpHello, sftpWelcome, sOpen(1, "/a", fRead), sv(pkt(sftpStatus, u32(1)))},
			incomplete: true},
	} {
		for _, n := range []int{0, 1, 7} {
			p := newSFTPParser()
			got := filesString(feed(p, tc.steps, n))
			l := p.log()
			if got != tc.want || l.incomplete != tc.incomplete || l.violated != tc.incomplete {
				t.Errorf("%s (chunks of %d): %q, incomplete %v, violated %v", name, n, got, l.incomplete, l.violated)
			}
		}
	}
}

// The parser tracks a bounded number of requests and open files: past
// them, it tracks no more and the list is incomplete, but it still checks
// the stream is SFTP.
func TestSFTPParserBounds(t *testing.T) {
	t.Parallel()
	steps := []step{sftpHello, sftpWelcome}
	for i := range uint32(sftpMaxPending + 1) {
		steps = append(steps, sOpen(i, "/f", fRead))
	}
	for i := range uint32(sftpMaxPending + 1) {
		steps = append(steps, sStatus(i, 2, ""))
	}
	p := newSFTPParser()
	if feed(p, steps, 0); !p.log().incomplete || p.log().violated {
		t.Errorf("too many requests in flight: incomplete %v, violated %v", p.log().incomplete, p.log().violated)
	}
	// Past the limit, a stream that stops being SFTP is still caught.
	if feed(p, []step{cl(pkt(99, u32(1)))}, 0); !p.log().violated {
		t.Error("a stream past the limit wasn't checked")
	}
	// Once stopped, the parser reads nothing more.
	n := len(p.log().files) + p.log().omitted
	p.input(sOpen(1, "/x", fRead).data)
	p.output(sHandle(1, "x").data)
	if len(p.log().files)+p.log().omitted != n {
		t.Error("a stopped parser went on")
	}

	// The same request id again replaces the request.
	steps = []step{sftpHello, sftpWelcome}
	for range sftpMaxPending + 1 {
		steps = append(steps, sOpen(1, "/f", fRead))
	}
	p = newSFTPParser()
	if feed(p, steps, 0); p.log().incomplete {
		t.Error("a reused request id was counted twice")
	}

	// A file opened past the limit is listed, with an unknown outcome.
	steps = []step{sftpHello, sftpWelcome}
	for i := range uint32(sftpMaxHandles + 1) {
		steps = append(steps, sOpen(i, "/f", fRead), sHandle(i, string(u32(i))))
	}
	steps = append(steps, sRead(9999, string(u32(sftpMaxHandles)), 0, 1))
	p = newSFTPParser()
	if feed(p, steps, 0); !p.log().incomplete || p.log().violated || len(p.log().files)+p.log().omitted != sftpMaxHandles+1 {
		t.Errorf("too many open files: incomplete %v, violated %v, %d files", p.log().incomplete, p.log().violated, len(p.log().files))
	}
}
