package recording

import (
	"encoding/binary"
	"strconv"
)

// The SFTP packets the file parser reads (draft-ietf-secsh-filexfer-02
// to -13, versions 3 to 6), beyond sftpInit and sftpVersion.
const (
	sftpOpen   = 3
	sftpClose  = 4
	sftpRead   = 5
	sftpWrite  = 6
	sftpStatus = 101
	sftpHandle = 102
	sftpData   = 103
)

// SFTP status codes the parser tells apart.
const (
	sftpOK  = 0
	sftpEOF = 1
)

// The open flags that say what a file is opened for: SSH_FXF_READ and
// SSH_FXF_WRITE in versions 3 and 4, and ACE4_READ_DATA and
// ACE4_WRITE_DATA, the same bits, in versions 5 and 6.
const sftpFlagWrite = 2

// Bounds of the SFTP parser.
const (
	// sftpMaxPacket is the longest packet it takes, past what any
	// implementation sends (OpenSSH's is 256KiB): a longer length is
	// a stream that isn't SFTP, as text read as a length is.
	sftpMaxPacket = 4 << 20
	// sftpKeep is the most of a packet kept to read its fields: the
	// rest, a write's or a read's data, is counted and dropped.
	sftpKeep = 8 << 10
	// sftpMaxPending is the most requests awaiting an answer it
	// tracks, and sftpMaxHandles the most open files: past them, it
	// tracks no more, and the list is incomplete.
	sftpMaxPending = 1024
	sftpMaxHandles = 1024
	// sftpMaxHandle is the longest handle the protocol allows.
	sftpMaxHandle = 256
)

// sftpStatusNames name the status codes of version 3, for a status
// without a message.
var sftpStatusNames = map[uint32]string{
	2: "no such file", 3: "permission denied", 4: "failure", 5: "bad message", 6: "no connection",
	7: "connection lost", 8: "operation unsupported",
}

// sftpStream splits one direction of an SFTP session into packets,
// keeping at most sftpKeep bytes of each, and checks each packet's type
// as soon as it comes: the first is init, the others one of types.
type sftpStream struct {
	init       byte
	types      func(byte) bool
	started    bool
	hdr        [4]byte
	nhdr       int
	size, left uint32
	body       []byte
}

// feed passes each whole packet in p, with what came before, to packet:
// its first sftpKeep bytes and its length. It returns false when a
// length or a type isn't one the peer sends, or packet returns false.
func (s *sftpStream) feed(p []byte, packet func(body []byte, size uint32) bool) bool {
	for len(p) > 0 {
		if s.nhdr < 4 {
			n := copy(s.hdr[s.nhdr:], p)
			s.nhdr += n
			p = p[n:]
			if s.nhdr < 4 {
				return true
			}
			s.size = binary.BigEndian.Uint32(s.hdr[:])
			if s.size == 0 || s.size > sftpMaxPacket {
				return false
			}
			s.left, s.body = s.size, s.body[:0]
		}
		n := min(int(s.left), len(p))
		if len(p) > 0 && s.left == s.size {
			typ := p[0]
			if !s.started && typ != s.init || s.started && !s.types(typ) {
				return false
			}
			s.started = true
		}
		if keep := sftpKeep - len(s.body); keep > 0 {
			s.body = append(s.body, p[:min(n, keep)]...)
		}
		s.left -= uint32(n) // #nosec G115 -- n is at most s.left.
		p = p[n:]
		if s.left == 0 {
			s.nhdr = 0
			if !packet(s.body, s.size) {
				return false
			}
		}
	}
	return true
}

// sftpReader reads a packet's fields; ok turns false at the first field
// past its end.
type sftpReader struct {
	b  []byte
	ok bool
}

func (r *sftpReader) take(n int) []byte {
	if !r.ok || len(r.b) < n {
		r.ok = false
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *sftpReader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *sftpReader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (r *sftpReader) str() []byte {
	n := r.u32()
	if int64(n) > int64(len(r.b)) {
		r.ok = false
		return nil
	}
	return r.take(int(n))
}

// sftpReq is a request awaiting its answer.
type sftpReq struct {
	typ    byte
	handle string
	path   string
	flags  uint32
	offset uint64
}

// sftpFile is an open file.
type sftpFile struct {
	f                        *TransferFile
	write                    bool
	wrote, read, eof, failed bool
}

// sftpParser lists the files of an SFTP session: every file opened, with
// the bytes read from or written to it, and how it was closed.
type sftpParser struct {
	l       fileLog
	in, out sftpStream
	pending map[uint32]sftpReq
	handles map[string]*sftpFile
	stopped bool
}

func newSFTPParser() *sftpParser {
	return &sftpParser{
		in:      sftpStream{init: sftpInit, types: sftpClientType},
		out:     sftpStream{init: sftpVersion, types: sftpServerType},
		pending: map[uint32]sftpReq{}, handles: map[string]*sftpFile{},
	}
}

func (p *sftpParser) log() *fileLog { return &p.l }

func (p *sftpParser) input(b []byte) {
	if !p.stopped && !p.in.feed(b, p.request) {
		p.stop()
	}
}

func (p *sftpParser) output(b []byte) {
	if !p.stopped && !p.out.feed(b, p.response) {
		p.stop()
	}
}

// stop gives up on a session that stopped speaking the protocol: its list
// is incomplete, and the files open have an unknown outcome.
func (p *sftpParser) stop() {
	p.stopped, p.l.incomplete, p.l.violated = true, true, true
	for _, h := range p.handles {
		if h.f.Outcome == OutcomePartial {
			h.f.Outcome = OutcomeUnknown
		}
	}
	p.pending, p.handles, p.in.body, p.out.body = nil, nil, nil, nil
}

// The packet types each side sends after its first (versions 3 to 6):
// the client's requests from SSH_FXP_OPEN to SSH_FXP_UNBLOCK and
// SSH_FXP_EXTENDED, and the server's answers from SSH_FXP_STATUS to
// SSH_FXP_ATTRS and SSH_FXP_EXTENDED_REPLY. SSH_FXP_INIT and
// SSH_FXP_VERSION come only first.
func sftpClientType(typ byte) bool { return typ >= sftpOpen && typ <= 23 || typ == 200 }
func sftpServerType(typ byte) bool { return typ >= sftpStatus && typ <= 105 || typ == 201 }

// request reads a packet from the user.
func (p *sftpParser) request(body []byte, size uint32) bool {
	typ := body[0]
	if typ == sftpInit {
		return true
	}
	r := &sftpReader{b: body[1:], ok: true}
	id := r.u32()
	switch typ {
	case sftpOpen:
		name := r.str()
		flags := r.u32()
		return r.ok && p.pend(id, sftpReq{typ: typ, path: cut(string(name), maxPath), flags: flags})
	case sftpRead:
		h := r.str()
		off := r.u64()
		_ = r.u32()
		if !r.ok || off > maxOffset {
			return false
		}
		if _, ok := p.handles[string(h)]; ok {
			return p.pend(id, sftpReq{typ: typ, handle: string(h), offset: off})
		}
	case sftpWrite:
		h := r.str()
		off := r.u64()
		n := r.u32()
		if !r.ok || off > maxOffset || int64(n) > int64(size)-int64(len(body)-len(r.b)) {
			return false
		}
		if f, ok := p.handles[string(h)]; ok {
			f.wrote, f.f.Direction = true, DirUpload
			f.f.Transferred += int64(n)
			f.f.Size = max(f.f.Size, int64(off)+int64(n)) // #nosec G115 -- offsets are at most maxOffset.
			return p.pend(id, sftpReq{typ: typ, handle: string(h)})
		}
	case sftpClose:
		h := r.str()
		if !r.ok {
			return false
		}
		if _, ok := p.handles[string(h)]; ok {
			return p.pend(id, sftpReq{typ: typ, handle: string(h)})
		}
	}
	return r.ok
}

// maxOffset is the largest file offset the parser takes, far past any
// file, so that sizes never overflow.
const maxOffset = 1 << 62

// pend tracks a request until its answer; past sftpMaxPending the
// request isn't tracked, and the list is incomplete.
func (p *sftpParser) pend(id uint32, req sftpReq) bool {
	if _, ok := p.pending[id]; !ok && len(p.pending) >= sftpMaxPending {
		p.l.incomplete = true
		return true
	}
	p.pending[id] = req
	return true
}

// response reads a packet from the server.
func (p *sftpParser) response(body []byte, size uint32) bool {
	typ := body[0]
	if typ == sftpVersion {
		return true
	}
	r := &sftpReader{b: body[1:], ok: true}
	id := r.u32()
	if !r.ok {
		return false
	}
	req, ok := p.pending[id]
	if !ok {
		return true
	}
	delete(p.pending, id)
	switch typ {
	case sftpStatus:
		code := r.u32()
		if !r.ok {
			return false
		}
		// Version 3 and later send a message; earlier ones don't.
		msg := string(r.str())
		p.status(req, code, statusMessage(code, msg))
	case sftpHandle:
		h := r.str()
		if !r.ok || len(h) > sftpMaxHandle || req.typ != sftpOpen {
			return false
		}
		dir := DirDownload
		if req.flags&sftpFlagWrite != 0 {
			dir = DirUpload
		}
		old, ok := p.handles[string(h)]
		if ok {
			p.finish(old, sftpOK, "")
		} else if len(p.handles) >= sftpMaxHandles {
			// Too many files open to follow another: it is listed,
			// with an outcome nobody knows.
			p.l.incomplete = true
			p.l.add(TransferFile{Path: req.path, Direction: dir, Outcome: OutcomeUnknown})
			return true
		}
		f := p.l.add(TransferFile{Path: req.path, Direction: dir, Outcome: OutcomePartial})
		p.handles[string(h)] = &sftpFile{f: f, write: dir == DirUpload}
	case sftpData:
		n := r.u32()
		if !r.ok || req.typ != sftpRead || int64(n) > int64(size)-int64(len(body)-len(r.b)) {
			return false
		}
		if h, ok := p.handles[req.handle]; ok {
			h.read = true
			if !h.wrote {
				h.f.Direction = DirDownload
			}
			h.f.Transferred += int64(n)
			h.f.Size = max(h.f.Size, int64(req.offset)+int64(n)) // #nosec G115 -- offsets are at most maxOffset.
		}
	}
	return true
}

// status acts on the status that answered req.
func (p *sftpParser) status(req sftpReq, code uint32, msg string) {
	if req.typ == sftpOpen {
		dir := DirDownload
		if req.flags&sftpFlagWrite != 0 {
			dir = DirUpload
		}
		p.l.add(TransferFile{Path: req.path, Direction: dir}).fail(msg)
		return
	}
	h, ok := p.handles[req.handle]
	if !ok {
		return
	}
	switch {
	case req.typ == sftpClose:
		delete(p.handles, req.handle)
		p.finish(h, code, msg)
	case req.typ == sftpRead && code == sftpEOF:
		h.eof = true
	case code != sftpOK && !h.failed:
		h.failed = true
		h.f.fail(msg)
	}
}

// finish sets a closed file's outcome: complete when it was written, read
// to its end (an empty file's first read is its end), or opened to write
// and closed empty; partial when it was read only in part.
func (p *sftpParser) finish(h *sftpFile, code uint32, msg string) {
	switch {
	case h.failed:
	case code != sftpOK:
		h.f.fail(msg)
	case h.wrote, h.eof, h.write && !h.read:
		h.f.Outcome = OutcomeComplete
	default:
		h.f.Outcome = OutcomePartial
	}
}

// statusMessage is what a status says: its message, or its code's name.
func statusMessage(code uint32, msg string) string {
	switch {
	case msg != "":
		return msg
	case sftpStatusNames[code] != "":
		return sftpStatusNames[code]
	}
	return "status " + strconv.FormatUint(uint64(code), 10)
}
