package recording

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestFileTransfer(t *testing.T) {
	t.Parallel()
	for cmd, want := range map[string]string{
		// What OpenSSH's scp and rsync clients send.
		"scp -t /tmp":                 transferSCP,
		"scp -f notes.txt":            transferSCP,
		"scp -v -r -p -d -t -- -dash": transferSCP,
		"scp -r -f /srv/dir":          transferSCP,
		"scp -t --":                   "",
		"rsync --server -vlogDtpre.iLsfxCIvu . /dest/":            transferRsync,
		"rsync --server --sender -vlogDtpre.iLsfxC . src/a src/b": transferRsync,
		// Bypass attempts, and other commands, are recorded.
		"scp ; bash -il":                     "",
		"scp -t /tmp; exec bash -i":          "",
		"scp -t /tmp && bash":                "",
		"scp -t /tmp | bash":                 "",
		"scp -t $(bash)":                     "",
		"scp -t `bash`":                      "",
		"scp -t /tmp\nbash":                  "",
		"scp -t /tmp > /dev/null":            "",
		"scp -t /tmp \\":                     "",
		"scp -t (x)":                         "",
		"scp -t /a /b":                       "",
		"scp -t -f /a":                       "",
		"scp -x -t /a":                       "",
		"scp -t -a":                          "",
		"scp -- -t /a":                       "",
		"scp /a":                             "",
		"/usr/bin/scp -t /tmp":               "",
		"sftp-server || bash":                "",
		"/usr/lib/openssh/sftp-server":       "",
		"rsync --server; bash":               "",
		"rsync --server -e.LsfxC . /a; bash": "",
		"rsync --server -e .":                "",
		"rsync --server -e . -x":             "",
		"rsync --server -e x /a":             "",
		"rsync a b":                          "",
		"rsync --server":                     "",
		"ls":                                 "",
		"":                                   "",
	} {
		if got := fileTransfer(KindExec, cmd, false); got != want {
			t.Errorf("fileTransfer(%q) = %q, want %q", cmd, got, want)
		}
	}
	if fileTransfer(KindSFTP, "sftp", false) != transferSFTP {
		t.Error("sftp isn't a file transfer")
	}
	// A session with a terminal is never one.
	if fileTransfer(KindSFTP, "sftp", true) != "" || fileTransfer(KindExec, "scp -t /tmp", true) != "" {
		t.Error("a session with a terminal is a file transfer")
	}
	if fileTransfer(KindSSH, "", false) != "" {
		t.Error("a shell is a file transfer")
	}
}

// sftpMsg is an sftp packet of typ with version v and n bytes more.
func sftpMsg(typ byte, v uint32, n int) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(5+n))
	b = append(b, typ)
	b = binary.BigEndian.AppendUint32(b, v)
	return append(b, make([]byte, n)...)
}

func rsyncMsg(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func TestSniffer(t *testing.T) {
	t.Parallel()
	type step struct {
		fromUser bool
		data     string
		want     verdict
	}
	for name, c := range map[string]struct {
		proto string
		steps []step
	}{
		"scp to":           {transferSCP, []step{{false, "\x00", undecided}, {true, "C0644 5 notes.txt\n", speaks}}},
		"scp from":         {transferSCP, []step{{true, "\x00", undecided}, {false, "C0644 5 notes", undecided}, {false, ".txt\nhello", speaks}}},
		"scp folder":       {transferSCP, []step{{false, "\x00", undecided}, {true, "D0755 0 dir\n", speaks}}},
		"scp times":        {transferSCP, []step{{false, "\x00", undecided}, {true, "T1 0 1 0\n", speaks}}},
		"scp end":          {transferSCP, []step{{false, "\x00", undecided}, {true, "E\n", speaks}}},
		"scp error":        {transferSCP, []step{{true, "\x00", undecided}, {false, "\x01scp: no", undecided}, {false, " such file\n", speaks}}},
		"scp shell":        {transferSCP, []step{{true, "ls\n", doesnt}}},
		"scp shell output": {transferSCP, []step{{false, "bash-5.2$ ", doesnt}}},
		"scp bad line":     {transferSCP, []step{{false, "\x00", undecided}, {true, "C0644 x y\n", doesnt}}},
		"scp slash":        {transferSCP, []step{{false, "\x00", undecided}, {true, "C0644 1 ../x\n", doesnt}}},
		"scp endless line": {transferSCP, []step{{false, "\x00", undecided}, {true, "C0644 1 " + strings.Repeat("x", sniffLimit), doesnt}}},
		"sftp":             {transferSFTP, []step{{true, string(sftpMsg(1, 3, 0)), undecided}, {false, string(sftpMsg(2, 3, 40)), speaks}}},
		"sftp split":       {transferSFTP, []step{{true, string(sftpMsg(1, 3, 0)[:3]), undecided}, {true, string(sftpMsg(1, 3, 0)[3:]), undecided}, {false, string(sftpMsg(2, 3, 0)), speaks}}},
		"sftp shell":       {transferSFTP, []step{{true, "id\n", undecided}, {true, "whoami\n", doesnt}}},
		"sftp wrong type":  {transferSFTP, []step{{true, string(sftpMsg(2, 3, 0)), doesnt}}},
		"sftp huge":        {transferSFTP, []step{{false, "\x7f\x00\x00\x00", doesnt}}},
		"sftp short":       {transferSFTP, []step{{false, "\x00\x00\x00\x01", doesnt}}},
		"sftp version":     {transferSFTP, []step{{true, string(sftpMsg(1, 99, 0)), doesnt}}},
		"rsync":            {transferRsync, []step{{true, string(rsyncMsg(31)), undecided}, {false, string(rsyncMsg(31)[:2]), undecided}, {false, string(rsyncMsg(31)[2:]), speaks}}},
		"rsync shell":      {transferRsync, []step{{true, "ls -la\n", doesnt}}},
		"rsync old":        {transferRsync, []step{{false, string(rsyncMsg(3)), doesnt}}},
	} {
		s := &sniffer{proto: c.proto}
		for i, st := range c.steps {
			var got verdict
			if st.fromUser {
				got = s.input([]byte(st.data))
			} else {
				got = s.output([]byte(st.data))
			}
			if got != st.want {
				t.Errorf("%s: step %d = %d, want %d", name, i, got, st.want)
			}
		}
	}

	// A session that ends undecided needs no recording when the server
	// sent nothing, or spoke the protocol.
	s := &sniffer{proto: transferSCP}
	if !s.quiet() {
		t.Error("a silent transfer isn't quiet")
	}
	s.output([]byte{0})
	if !s.quiet() {
		t.Error("an acknowledged transfer isn't quiet")
	}
	s = &sniffer{proto: transferSCP}
	s.output([]byte("C0644 1 x"))
	if s.quiet() {
		t.Error("an unfinished line is quiet")
	}
}
