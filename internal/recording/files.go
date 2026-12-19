package recording

// The files of scp and sftp sessions (§7.11.4): each file's path,
// direction, size and outcome, read from the protocol as it passes, never
// its contents. A parser sees the user's input and the server's output,
// keeps only the fields it needs and a bounded amount of state, and never
// holds up or changes the stream; when the stream stops making sense to
// it, it stops and the session's file list is marked incomplete.

// TransferFile directions.
const (
	DirUpload   = "upload"
	DirDownload = "download"
)

// TransferFile outcomes: complete when the file was moved and both sides agreed;
// partial when the session ended, or the client stopped, before that;
// failed when either side reported an error for it; unknown when the
// parser stopped (an incomplete list) while it was being moved.
const (
	OutcomeComplete = "complete"
	OutcomePartial  = "partial"
	OutcomeFailed   = "failed"
	OutcomeUnknown  = "unknown"
)

// Limits on what a session's file list keeps.
const (
	// MaxFiles is the most files a session lists; the files past it
	// are counted, not listed.
	MaxFiles = 1000
	// maxPath is the most bytes of a file's path kept.
	maxPath = 1 << 10
	// maxFileError is the most bytes of an error message kept.
	maxFileError = 256
)

// TransferFile is a file an scp or sftp session moved, or tried to.
type TransferFile struct {
	Path      string
	Direction string
	// Size is the file's size as the transfer knows it: what scp
	// announced, or for sftp the furthest offset read or written.
	Size int64
	// Transferred counts the file's bytes that went through the
	// gateway.
	Transferred int64
	Outcome     string
	// Error is the message of the side that failed it, when there was
	// one.
	Error string
}

// fileLog is a session's file list as its parser builds it.
type fileLog struct {
	files []*TransferFile
	// omitted counts the files past MaxFiles.
	omitted int
	// incomplete is set when the list misses files or outcomes: the
	// parser stopped, or reached a limit of what it tracks.
	incomplete bool
	// violated is set when the stream stopped speaking its protocol,
	// which the parser stopped at.
	violated bool
}

// add lists a file and returns it for the parser to update; past
// MaxFiles the file is counted, and what is returned is listed nowhere.
func (l *fileLog) add(f TransferFile) *TransferFile {
	f.Path = cut(f.Path, maxPath)
	f.Error = cut(f.Error, maxFileError)
	if len(l.files) >= MaxFiles {
		l.omitted++
		return &f
	}
	l.files = append(l.files, &f)
	return &f
}

// list is the files, in the order they started.
func (l *fileLog) list() []TransferFile {
	out := make([]TransferFile, len(l.files))
	for i, f := range l.files {
		out[i] = *f
	}
	return out
}

// fail sets a file's outcome to failed with the message, cut to
// maxFileError.
func (f *TransferFile) fail(msg string) {
	f.Outcome, f.Error = OutcomeFailed, cut(msg, maxFileError)
}

// fileParser reads a transfer's files from its streams: in is what the
// user sent, out what the server sent. Neither returns an error: a
// parser whose stream stops speaking its protocol marks its log violated
// and incomplete and ignores the rest; one that reaches a limit of what
// it tracks marks its log incomplete and goes on checking the protocol.
// What is still being moved when the session ends stays partial.
type fileParser interface {
	input(p []byte)
	output(p []byte)
	// stop gives up, as when the parser couldn't see all of the stream.
	stop()
	log() *fileLog
}

// newFileParser returns the parser of a transfer's files, or nil for a
// protocol whose files aren't listed (rsync).
func newFileParser(proto, command string) fileParser {
	switch proto {
	case transferSFTP:
		return newSFTPParser()
	case transferSCP:
		return newSCPParser(command)
	}
	return nil
}
