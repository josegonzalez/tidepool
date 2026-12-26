package recording

import (
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Bounds of the scp parser.
const (
	// scpMaxLine is the most of a line it keeps: a longer error line is
	// cut, and no scp sends a longer protocol line.
	scpMaxLine = 4<<10 + 64
	// scpMaxDepth is the deepest folder it names: deeper folders are
	// counted, their files listed under the deepest one named, and the
	// list is incomplete.
	scpMaxDepth = 256
)

// What the scp sender is doing, as the parser follows it.
const (
	scpReady      = iota // waiting for the receiver to say it is ready
	scpReadLine          // reading a protocol line
	scpWait              // waiting for the receiver's answer
	scpData              // sending a file's contents
	scpStatus            // sending the byte that ends a file's contents
	scpStatusLine        // sending the error that ends a file's contents
)

// What the receiver's next answer answers.
const (
	scpAckNone = iota
	scpAckReady
	scpAckFile
	scpAckDir
	scpAckEnd
	scpAckTime
	scpAckData
)

var (
	scpFileLine = regexp.MustCompile(`^C[0-7]{4} ([0-9]{1,19}) (.+)$`)
	scpDirLine  = regexp.MustCompile(`^D[0-7]{4} [0-9]{1,19} (.+)$`)
	scpTimeLine = regexp.MustCompile(`^T[0-9]+ [0-9]+ [0-9]+ [0-9]+$`)
)

// scpParser lists the files of a legacy scp session (scp -t to upload,
// scp -f to download): the sender announces each file with a C line, its
// size and name, sends its contents and a status byte, and the receiver
// answers each step with a zero byte or an error line. Folders are D and
// E lines around their files.
type scpParser struct {
	l      fileLog
	upload bool
	// target is the path the command names; dirTarget is set when it is
	// known to be a folder the files go in.
	target    string
	dirTarget bool

	dirs []string
	// long is set when the sender's line was cut.
	long bool
	// deep counts the folders entered past scpMaxDepth.
	deep    int
	state   int
	expect  int
	line    []byte
	left    int64
	cur     *TransferFile
	sendErr bool
	pending string
	// The receiver's answer being read: rline is set while an error
	// line is.
	rline   bool
	ack     []byte
	stopped bool
}

func newSCPParser(command string) *scpParser {
	p := &scpParser{expect: scpAckReady}
	f := strings.Fields(command)
	for _, a := range f[1 : len(f)-1] {
		switch a {
		case "-t":
			p.upload = true
		case "-d":
			p.dirTarget = true
		}
	}
	target := f[len(f)-1]
	if target == "." || strings.HasSuffix(target, "/") {
		p.dirTarget = true
	}
	// A copy, which doesn't keep the whole command in memory.
	p.target = strings.Clone(cut(target, maxCommand))
	return p
}

func (p *scpParser) log() *fileLog { return &p.l }

func (p *scpParser) input(b []byte) {
	if p.upload {
		p.send(b)
	} else {
		p.receive(b)
	}
}

func (p *scpParser) output(b []byte) {
	if p.upload {
		p.receive(b)
	} else {
		p.send(b)
	}
}

// stop gives up on a session that stopped speaking the protocol: its list
// is incomplete, and a file being sent has an unknown outcome.
func (p *scpParser) stop() {
	p.stopped, p.l.incomplete, p.l.violated = true, true, true
	if p.cur != nil && p.cur.Outcome == OutcomePartial {
		p.cur.Outcome = OutcomeUnknown
	}
	p.cur, p.line, p.ack, p.dirs = nil, nil, nil, nil
}

// readLine adds b's bytes up to a line break to buf, keeping at most
// scpMaxLine of them, and returns the line without its break once whole,
// the bytes left, and whether bytes were dropped.
func readLine(buf, b []byte) (line, rest []byte, whole, long bool) {
	i := 0
	for i < len(b) && b[i] != '\n' {
		i++
	}
	keep := min(i, scpMaxLine-len(buf))
	buf = append(buf, b[:keep]...)
	long = keep < i
	if i == len(b) {
		return buf, nil, false, long
	}
	return buf, b[i+1:], true, long
}

// send follows the sender's stream.
func (p *scpParser) send(b []byte) {
	for len(b) > 0 && !p.stopped {
		switch p.state {
		case scpReady, scpWait:
			// The sender waits for every answer.
			p.stop()
		case scpReadLine, scpStatusLine:
			line, rest, whole, long := readLine(p.line, b)
			p.line, b, p.long = line, rest, p.long || long
			if whole {
				p.lineDone(string(line))
				p.line, p.long = p.line[:0], false
			}
		case scpData:
			n := min(p.left, int64(len(b)))
			p.cur.Transferred += n
			p.left -= n
			b = b[n:]
			if p.left == 0 {
				p.state = scpStatus
			}
		case scpStatus:
			c := b[0]
			b = b[1:]
			switch c {
			case 0:
				p.state, p.expect = scpWait, scpAckData
			case 1, 2:
				p.state, p.line = scpStatusLine, append(p.line[:0], c)
			default:
				p.stop()
			}
		}
	}
}

// lineDone acts on a whole line from the sender.
func (p *scpParser) lineDone(line string) {
	if p.state == scpStatusLine {
		// The sender couldn't read the file it was sending.
		p.cur.fail(line[1:])
		p.sendErr = true
		p.state, p.expect = scpWait, scpAckData
		return
	}
	if line == "" || p.long && line[0] != 1 && line[0] != 2 {
		p.stop()
		return
	}
	switch line[0] {
	case 1, 2:
		// A file the sender couldn't send. A server's errors name its
		// own files; a client's, files on the user's computer, which
		// aren't listed.
		// Named by the path the download asked for, or the folder it
		// was in.
		if !p.upload {
			at := p.target
			if len(p.dirs) > 0 {
				at = p.path("")
			}
			p.l.add(TransferFile{Path: at, Direction: DirDownload}).fail(line[1:])
		}
		return
	case 'C':
		m := scpFileLine.FindStringSubmatch(line)
		if m == nil || !scpName(m[2]) {
			break
		}
		size, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || size > maxOffset {
			break
		}
		dir := DirDownload
		if p.upload {
			dir = DirUpload
		}
		p.cur = p.l.add(TransferFile{Path: p.path(m[2]), Direction: dir, Size: size, Outcome: OutcomePartial})
		p.sendErr = false
		p.state, p.expect = scpWait, scpAckFile
		return
	case 'D':
		if m := scpDirLine.FindStringSubmatch(line); m != nil && scpName(m[1]) {
			p.pending = m[1]
			p.state, p.expect = scpWait, scpAckDir
			return
		}
	case 'E':
		if line == "E" && len(p.dirs)+p.deep > 0 {
			p.state, p.expect = scpWait, scpAckEnd
			return
		}
	case 'T':
		if scpTimeLine.MatchString(line) {
			p.state, p.expect = scpWait, scpAckTime
			return
		}
	}
	p.stop()
}

// scpName reports whether name is one file name, as scp sends it.
func scpName(name string) bool {
	return name != "." && name != ".." && !strings.Contains(name, "/")
}

// path is where a file named name, in the folders the sender is in, is
// on the server: under the folder of the path a download names, or
// under the target of an upload. An upload's target is the file or
// folder itself when its name is the target's last element, as when
// copying to a new name, and otherwise the folder the file goes in.
func (p *scpParser) path(name string) string {
	parts := append(append([]string{}, p.dirs...), name)
	if !p.upload {
		return path.Join(append([]string{path.Dir(path.Clean(p.target))}, parts...)...)
	}
	if !p.dirTarget && parts[0] == path.Base(p.target) {
		return path.Join(append([]string{path.Dir(p.target)}, parts...)...)
	}
	return path.Join(append([]string{p.target}, parts...)...)
}

// receive follows the receiver's answers.
func (p *scpParser) receive(b []byte) {
	for len(b) > 0 && !p.stopped {
		if !p.rline {
			c := b[0]
			b = b[1:]
			switch c {
			case 0:
				p.answered(true, "")
			case 1, 2:
				p.rline, p.ack = true, p.ack[:0]
			default:
				p.stop()
			}
			continue
		}
		line, rest, whole, _ := readLine(p.ack, b)
		p.ack, b = line, rest
		if whole {
			p.rline = false
			p.answered(false, string(line))
		}
	}
}

// answered acts on the receiver's answer: ok, or an error with msg.
func (p *scpParser) answered(ok bool, msg string) {
	expect := p.expect
	p.expect = scpAckNone
	switch expect {
	case scpAckNone:
		// A receiver may report an error unasked as it gives up; it
		// never acknowledges unasked.
		if ok {
			p.stop()
		}
		return
	case scpAckFile:
		switch {
		case !ok:
			p.cur.fail(msg)
			p.cur = nil
		case p.cur.Size == 0:
			p.state = scpStatus
			return
		default:
			p.state, p.left = scpData, p.cur.Size
			return
		}
	case scpAckDir:
		switch {
		case !ok:
		case len(p.dirs) >= scpMaxDepth:
			p.deep++
			p.l.incomplete = true
		default:
			p.dirs = append(p.dirs, p.pending)
		}
	case scpAckEnd:
		if p.deep > 0 {
			p.deep--
		} else {
			p.dirs = p.dirs[:len(p.dirs)-1]
		}
	case scpAckData:
		switch {
		case p.sendErr:
		case ok:
			p.cur.Outcome = OutcomeComplete
		default:
			p.cur.fail(msg)
		}
		p.cur = nil
	}
	p.state = scpReadLine
}
