package recording

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// step is one message of a transfer: from the user ('c'), the server's
// stdout ('s') or the server's stderr ('e').
type step struct {
	from byte
	data []byte
}

func cl(b ...[]byte) step { return step{'c', join(b)} }
func sv(b ...[]byte) step { return step{'s', join(b)} }
func se(str string) step  { return step{'e', []byte(str)} }

// cls and svs are steps of text.
func cls(str string) step { return step{'c', []byte(str)} }
func svs(str string) step { return step{'s', []byte(str)} }

func join(b [][]byte) []byte {
	var out []byte
	for _, p := range b {
		out = append(out, p...)
	}
	return out
}

// feed passes a conversation to a parser in chunks of at most n bytes (0
// for whole steps), and returns its files once the session ends.
func feed(p fileParser, steps []step, n int) []TransferFile {
	for _, st := range steps {
		if st.from == 'e' {
			continue
		}
		b := st.data
		for len(b) > 0 {
			k := len(b)
			if n > 0 {
				k = min(n, k)
			}
			if st.from == 'c' {
				p.input(b[:k])
			} else {
				p.output(b[:k])
			}
			b = b[k:]
		}
	}
	return p.log().list()
}

// SFTP packet fields.
func u8(v byte) []byte    { return []byte{v} }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func u64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func str(v string) []byte { return append(u32(uint32(len(v))), v...) }

// pkt is an SFTP packet of the type with its fields.
func pkt(typ byte, fields ...[]byte) []byte {
	body := append([]byte{typ}, join(fields)...)
	return append(u32(uint32(len(body))), body...)
}

var (
	sftpHello   = cl(pkt(sftpInit, u32(3)))
	sftpWelcome = sv(pkt(sftpVersion, u32(3)))
)

func sOpen(id uint32, name string, flags uint32) step {
	return cl(pkt(sftpOpen, u32(id), str(name), u32(flags), u32(0)))
}
func sHandle(id uint32, h string) step { return sv(pkt(sftpHandle, u32(id), str(h))) }
func sRead(id uint32, h string, off uint64, n uint32) step {
	return cl(pkt(sftpRead, u32(id), str(h), u64(off), u32(n)))
}
func sWrite(id uint32, h string, off uint64, data string) step {
	return cl(pkt(sftpWrite, u32(id), str(h), u64(off), str(data)))
}
func sData(id uint32, data string) step { return sv(pkt(sftpData, u32(id), str(data))) }
func sClose(id uint32, h string) step   { return cl(pkt(sftpClose, u32(id), str(h))) }
func sStatus(id, code uint32, msg string) step {
	return sv(pkt(sftpStatus, u32(id), u32(code), str(msg), str("")))
}

// Open flags: read, and write|create|truncate.
const (
	fRead  = 1
	fWrite = 2 | 8 | 16
)

// scpFileSteps are the steps of one file an scp sender sends whole and
// the receiver takes, the sender being the user when up.
func scpFileSteps(up bool, name, data string) []step {
	snd, rcv := svs, cls
	if up {
		snd, rcv = cls, svs
	}
	return []step{snd(fmt.Sprintf("C0644 %d %s\n", len(data), name)), rcv("\x00"), snd(data + "\x00"), rcv("\x00")}
}

// fileString is a file as tests compare it.
func fileString(f TransferFile) string {
	s := fmt.Sprintf("%s %s %d/%d %s", f.Direction, f.Path, f.Transferred, f.Size, f.Outcome)
	if f.Error != "" {
		s += " (" + f.Error + ")"
	}
	return s
}

func filesString(fs []TransferFile) string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = fileString(f)
	}
	return strings.Join(out, "; ")
}
