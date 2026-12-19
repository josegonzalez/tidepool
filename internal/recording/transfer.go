package recording

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"time"
)

// The file transfer protocols whose contents are never recorded
// (§7.11.4).
const (
	transferSCP   = "scp"
	transferSFTP  = "sftp"
	transferRsync = "rsync"
)

// shellMeta are the bytes that let a command line run more than one
// command, or something other than what it names.
const shellMeta = ";|&$`()<>\n\r\\"

// fileTransfer names the file transfer protocol a session asks for, or
// "" when it asks for something else: the sftp subsystem, or a command
// shaped exactly as OpenSSH's scp and rsync clients send it. A session
// with a terminal is never a transfer, nor a command line with shell
// metacharacters in it.
func fileTransfer(kind, command string, pty bool) string {
	switch {
	case pty:
		return ""
	case kind == KindSFTP:
		return transferSFTP
	case kind != KindExec || strings.ContainsAny(command, shellMeta):
		return ""
	}
	f := strings.Fields(command)
	switch {
	case scpCommand(f):
		return transferSCP
	case rsyncCommand(f):
		return transferRsync
	}
	return ""
}

// scpCommand reports whether f is a remote scp as OpenSSH's client runs
// it: "scp", some of -v -r -p -d, one of -t (to) and -f (from), "--"
// when the path starts with "-", and one path.
func scpCommand(f []string) bool {
	if len(f) < 3 || f[0] != "scp" {
		return false
	}
	modes, i := 0, 1
	for ; i < len(f)-1; i++ {
		switch f[i] {
		case "-t", "-f":
			modes++
			continue
		case "-v", "-r", "-p", "-d":
			continue
		case "--":
			i++
		default:
			return false
		}
		break
	}
	path := f[len(f)-1]
	return modes == 1 && i == len(f)-1 && (f[i-1] == "--" || !strings.HasPrefix(path, "-"))
}

// rsyncCommand reports whether f is a remote rsync as its client runs
// it: "rsync --server", its options, ".", and one or more paths.
func rsyncCommand(f []string) bool {
	if len(f) < 4 || f[0] != "rsync" || f[1] != "--server" {
		return false
	}
	i := 2
	for i < len(f) && strings.HasPrefix(f[i], "-") {
		i++
	}
	if i >= len(f)-1 || f[i] != "." {
		return false
	}
	for _, p := range f[i+1:] {
		if strings.HasPrefix(p, "-") {
			return false
		}
	}
	return true
}

// sniffLimit is the most of each direction a sniffer reads to decide,
// and sniffTimeout how long it waits: a session undecided past either
// is recorded.
const (
	sniffLimit   = 4 << 10
	sniffTimeout = 10 * time.Second
)

// What a sniffer decided.
type verdict int

const (
	undecided verdict = iota
	speaks
	doesnt
)

// sniffer checks that a file transfer speaks its protocol: that the
// first bytes each way are what an scp, sftp or rsync client and server
// send first. It reads the first message of each direction only, and
// the server's stdout, not its stderr; the files of scp and sftp
// sessions are read past it (fileParser).
type sniffer struct {
	proto   string
	in, out []byte
	// stderr is set when the server wrote on stderr before the sniffer
	// decided.
	stderr bool
}

// input and output add what the user and the server sent, and return
// what the sniffer decides with them.
func (s *sniffer) input(p []byte) verdict  { s.in = appendUpTo(s.in, p); return s.verdict() }
func (s *sniffer) output(p []byte) verdict { s.out = appendUpTo(s.out, p); return s.verdict() }

func appendUpTo(b, p []byte) []byte {
	return append(b, p[:min(len(p), sniffLimit+1-len(b))]...)
}

// verdict is doesnt when either direction doesn't speak the protocol,
// speaks when both do, and undecided otherwise.
func (s *sniffer) verdict() verdict {
	in, out := s.check(s.in, true), s.check(s.out, false)
	switch {
	case in == doesnt || out == doesnt:
		return doesnt
	case in == speaks && out == speaks:
		return speaks
	}
	return undecided
}

// quiet reports whether a session that ended undecided needs no
// recording: the server sent nothing at all, or spoke the protocol on
// stdout. A server that wrote only on stderr isn't quiet.
func (s *sniffer) quiet() bool {
	return len(s.out) == 0 && !s.stderr || s.check(s.out, false) == speaks
}

// check decides one direction from its first bytes.
func (s *sniffer) check(b []byte, fromUser bool) verdict {
	var v verdict
	switch s.proto {
	case transferSCP:
		v = scpMessage(b)
	case transferSFTP:
		typ := byte(sftpVersion)
		if fromUser {
			typ = sftpInit
		}
		v = sftpPacket(b, typ)
	default:
		v = rsyncGreeting(b)
	}
	if v == undecided && len(b) > sniffLimit {
		return doesnt
	}
	return v
}

// scpLine is an scp protocol line: a file, a folder, times, or the end
// of a folder.
var scpLine = regexp.MustCompile(`^(C[0-7]{4} [0-9]+ [^/]+|D[0-7]{4} 0 [^/]+|T[0-9]+ [0-9]+ [0-9]+ [0-9]+|E)$`)

// scpMessage checks scp's first message: the zero byte that
// acknowledges, an error (1 or 2 and a line), or a protocol line.
func scpMessage(b []byte) verdict {
	if len(b) == 0 {
		return undecided
	}
	line, _, whole := bytes.Cut(b, []byte{'\n'})
	switch b[0] {
	case 0:
		return speaks
	case 1, 2:
		if whole {
			return speaks
		}
		return undecided
	case 'C', 'D', 'T', 'E':
		switch {
		case !whole:
			return undecided
		case scpLine.Match(line):
			return speaks
		}
	}
	return doesnt
}

// SFTP packet types (draft-ietf-secsh-filexfer-02) and the largest first
// packet a sniffer takes as one.
const (
	sftpInit    = 1
	sftpVersion = 2
	sftpMaxInit = 64 << 10
)

// sftpPacket checks sftp's first packet: its length, its type (typ) and
// a protocol version up to 6.
func sftpPacket(b []byte, typ byte) verdict {
	if len(b) >= 4 {
		if n := binary.BigEndian.Uint32(b); n < 5 || n > sftpMaxInit {
			return doesnt
		}
	}
	if len(b) >= 5 && b[4] != typ {
		return doesnt
	}
	if len(b) < 9 {
		return undecided
	}
	if binary.BigEndian.Uint32(b[5:]) > 6 {
		return doesnt
	}
	return speaks
}

// rsyncGreeting checks rsync's first message, which each side sends: its
// protocol version as a 32-bit little-endian number.
func rsyncGreeting(b []byte) verdict {
	if len(b) < 4 {
		return undecided
	}
	if v := binary.LittleEndian.Uint32(b); v < 20 || v > 99 {
		return doesnt
	}
	return speaks
}
