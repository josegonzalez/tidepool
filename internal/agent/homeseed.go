package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// Home seeding (§7.9.2.1): the agent reads its owner's home seed from
// the control server, downloads their archives into its state
// directory, and streams the files and the archives' entries to a
// process of its own binary (home-write) running as the owner, which
// writes them into the home with homeseed.Apply: confined to the home,
// following no link, and never setuid. Running as the owner means the
// kernel's permissions apply too, as they would to the owner's own
// writes.

const (
	// maxHomeSeed bounds GET /agent/home-seed's answer: home files of a
	// template version and a user, 256 KiB each, once escaped, and the
	// archives' list.
	maxHomeSeed = 8 << 20
	// homeSeedTimeout is a home_seed attempt's time limit, which may
	// download and unpack 200MB of archives.
	homeSeedTimeout = 10 * time.Minute
	// maxWriterOutput bounds what home-write prints.
	maxWriterOutput = 1 << 20
	// HomeWriteCommand is the hidden command that writes a seed as the
	// owner.
	HomeWriteCommand = "home-write"
)

// homeWriter writes the seed read from r into the account's home,
// whose path is home, or, for a dry run, works out what it would write.
// An allow set limits the files it overwrites to those in it.
type homeWriter func(ctx context.Context, a gen.AgentAccount, home string, dryRun bool, allow map[string]bool,
	r io.Reader) (homeseed.Result, error)

// contentError is a seed whose content can't be written: an archive
// that isn't one, or one over its limits. The home_seed step leaves the
// home without the seed rather than fail the server (§7.9.2.1).
type contentError struct{ err error }

func (e *contentError) Error() string { return e.err.Error() }
func (e *contentError) Unwrap() error { return e.err }

// homeSeeder applies an owner's home seed.
type homeSeeder struct {
	// fetch reads a JSON answer from the agent listener, and download a
	// body into w, at most limit bytes, with the agent's certificate.
	fetch    func(ctx context.Context, path string, out any, limit int64) error
	download func(ctx context.Context, path string, w io.Writer, limit int64) error
	stateDir string
	write    homeWriter
	// secrets fetches the values of the files that hold a secret
	// (§7.19).
	secrets *secretFetcher
	// held, when set, is told the files holding a secret that were
	// written, and what they hold, which is masked in what the owner's
	// commands print (§7.20.1).
	held func(a gen.AgentAccount, files map[string][]byte)
	// wrote, when set, is told every file the seed wrote, or, when the
	// writer failed or lists too many to say, may have.
	wrote func(a gen.AgentAccount, paths map[string]bool)
}

// apply writes the account's home seed, or, for a dry run, says what it
// would write, overwriting only files in allow when it is set.
func (h *homeSeeder) apply(ctx context.Context, a gen.AgentAccount, dryRun bool, allow map[string]bool) (homeseed.Result, error) {
	p, err := h.prepare(ctx, a)
	if err != nil {
		return homeseed.Result{}, err
	}
	defer p.close()
	return h.writeSeed(ctx, a, p, dryRun, allow)
}

// preparedSeed is a seed read from the control server, its archives
// downloaded and checked, which writeSeed may write more than once.
type preparedSeed struct {
	seed  gen.AgentHomeSeed
	files []*os.File
	// unfetched are the owner's files, by index, whose secret couldn't
	// be fetched, with why: they are skipped and listed.
	unfetched map[int]string
}

// close removes the downloaded archives.
func (p *preparedSeed) close() {
	for _, f := range p.files {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
}

// prepare reads the account's home seed, downloads its archives into
// the state folder, and checks every one, reading every file in it, so
// nothing is written unless all of it can be. An archive whose content
// can't be written is a contentError; one the agent couldn't read from
// its own disk isn't.
func (h *homeSeeder) prepare(ctx context.Context, a gen.AgentAccount) (*preparedSeed, error) {
	if h == nil {
		return nil, errors.New("the agent can't seed homes")
	}
	if !loginRE.MatchString(a.Login) || a.Uid <= 0 || a.Gid <= 0 {
		return nil, fmt.Errorf("the account %q has no login, uid and gid to seed a home for", a.Login)
	}
	p := &preparedSeed{}
	if err := h.fetch(ctx, "/agent/home-seed", &p.seed, maxHomeSeed); err != nil {
		return nil, fmt.Errorf("reading the home seed: %w", err)
	}
	if err := h.fetchSecrets(ctx, p); err != nil {
		return nil, err
	}
	p.files = make([]*os.File, 0, len(p.seed.Archives))
	for _, x := range p.seed.Archives {
		f, err := h.fetchArchive(ctx, x.Id, x.SizeBytes, x.Sha256)
		if f != nil {
			p.files = append(p.files, f)
		}
		if err != nil {
			p.close()
			return nil, fmt.Errorf("downloading the archive %q: %w", x.Name, err)
		}
		tr := &trackedReader{r: f}
		if _, err := homeseed.Check(tr, x.SizeBytes); err != nil {
			p.close()
			if tr.err != nil {
				return nil, fmt.Errorf("reading the archive %q: %w", x.Name, tr.err)
			}
			return nil, &contentError{fmt.Errorf("the archive %q: %w", x.Name, err)}
		}
	}
	return p, nil
}

// fetchSecrets fills in the files that hold a secret's value, fetched
// from its store. A template's file whose secret can't be fetched is an
// error, so the step is tried again rather than the home left without
// it; the owner's own is skipped and listed.
func (h *homeSeeder) fetchSecrets(ctx context.Context, p *preparedSeed) error {
	var stores []gen.AgentSecretStore
	if p.seed.Stores != nil {
		stores = *p.seed.Stores
	}
	var ss *storeSessions
	for i, f := range p.seed.Files {
		if f.Secret == nil {
			continue
		}
		if ss == nil {
			ss = h.secrets.sessions(stores)
		}
		value, err := ss.value(ctx, *f.Secret)
		switch {
		case err == nil:
			p.seed.Files[i].Content = string(value)
		case ctx.Err() != nil:
			return ctx.Err()
		case !f.Secret.User:
			return fmt.Errorf("fetching the secret %s for %s: %w", secretName(*f.Secret), f.Path, err)
		default:
			if p.unfetched == nil {
				p.unfetched = map[int]string{}
			}
			p.unfetched[i] = "the secret " + secretName(*f.Secret) + " couldn't be fetched: " + err.Error()
		}
	}
	return nil
}

// writeSeed streams the prepared seed to the writer. What fails in the
// stream for the archives' content, rather than for reading the agent's
// own files or the writer ending, is a contentError.
func (h *homeSeeder) writeSeed(ctx context.Context, a gen.AgentAccount, p *preparedSeed, dryRun bool,
	allow map[string]bool) (homeseed.Result, error) {
	var mine homeseed.Result
	readers := make([]*trackedReader, len(p.files))
	for i, f := range p.files {
		readers[i] = &trackedReader{r: f}
	}
	pr, pw := io.Pipe()
	out := &trackedWriter{w: pw}
	streamed := make(chan error, 1)
	added := map[string]bool{}
	go func() {
		err := h.stream(out, p, readers, &mine, added)
		_ = pw.CloseWithError(err)
		streamed <- err
	}()
	res, err := h.write(ctx, a, "/home/"+a.Login, dryRun, allow, pr)
	_ = pr.CloseWithError(errors.New("the writer ended"))
	serr := <-streamed
	if err == nil {
		for _, s := range res.Skipped {
			delete(added, s.Path)
		}
	} else {
		// Only those the writer says it wrote are the seed's: the rest
		// stay on the secrets step's record, which removals go by.
		maps.DeleteFunc(added, func(p string, _ bool) bool { return !slices.Contains(res.Written, p) })
	}
	if !dryRun && h.wrote != nil {
		h.wrote(a, added)
	}
	if serr != nil && out.err == nil && !slices.ContainsFunc(readers, func(r *trackedReader) bool { return r.err != nil }) {
		return homeseed.Result{}, &contentError{fmt.Errorf("streaming the seed: %w", serr)}
	}
	if err != nil {
		return homeseed.Result{}, err
	}
	if serr != nil {
		return homeseed.Result{}, fmt.Errorf("streaming the seed: %w", serr)
	}
	res.Merge(mine)
	if !dryRun && h.held != nil {
		files := map[string][]byte{}
		for _, f := range p.seed.Files {
			if f.Secret != nil && added[f.Path] {
				files[f.Path] = []byte(f.Content)
			}
		}
		h.held(a, files)
	}
	return res, nil
}

// trackedReader notes a read of the agent's own file that failed.
type trackedReader struct {
	r   io.ReaderAt
	err error
}

func (t *trackedReader) ReadAt(b []byte, off int64) (int, error) {
	n, err := t.r.ReadAt(b, off)
	if err != nil && !errors.Is(err, io.EOF) {
		t.err = err
	}
	return n, err
}

// trackedWriter notes a write to the writer that failed.
type trackedWriter struct {
	w   io.Writer
	err error
}

func (t *trackedWriter) Write(b []byte) (int, error) {
	n, err := t.w.Write(b)
	if err != nil {
		t.err = err
	}
	return n, err
}

// stream writes the seed to w: the files in order, then each archive's
// entries, noting in skipped what it leaves out and in added the files
// it streamed.
func (h *homeSeeder) stream(w io.Writer, p *preparedSeed, files []*trackedReader, skipped *homeseed.Result, added map[string]bool) error {
	seed := p.seed
	meta := seed.Archives
	st := homeseed.NewStream(w)
	st.Added = func(p string) { added[p] = true }
	for i, f := range seed.Files {
		if why, ok := p.unfetched[i]; ok {
			skipped.Skip(f.Path, why)
			continue
		}
		mode, err := homeseed.ParseMode(f.Mode)
		if err == nil {
			err = homeseed.CheckPath(f.Path)
		}
		if err != nil {
			skipped.Skip(f.Path, err.Error())
			continue
		}
		if err := st.File(f.Path, mode, []byte(f.Content)); err != nil {
			return err
		}
	}
	for i, f := range files {
		skips, err := st.Archive(f, meta[i].SizeBytes)
		for _, s := range skips {
			skipped.Skip(meta[i].Name+": "+s.Path, s.Reason)
		}
		if err != nil {
			return fmt.Errorf("the archive %q: %w", meta[i].Name, err)
		}
	}
	return st.Close()
}

// fetchArchive downloads an archive into a file in the state directory,
// checking its size and hash, and returns the file, open; the caller
// removes it.
func (h *homeSeeder) fetchArchive(ctx context.Context, id string, size int64, sum string) (*os.File, error) {
	if size < 0 || size > homeseed.MaxArchiveBytes {
		return nil, fmt.Errorf("the archive's size %d is over the limit", size)
	}
	if err := os.MkdirAll(h.stateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(h.stateDir, "home-archive-*")
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, hash)}
	err = h.download(ctx, "/agent/home-seed/archives/"+id, cw, size+1)
	switch {
	case err != nil:
	case cw.n != size:
		err = fmt.Errorf("it held %d bytes, not %d", cw.n, size)
	case hex.EncodeToString(hash.Sum(nil)) != sum:
		err = errors.New("its SHA-256 doesn't match")
	}
	return f, err
}

// countWriter counts what passes through it.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// summary is a home seed's result as the step's detail says it.
func seedSummary(res homeseed.Result, dryRun bool) string {
	verb := "wrote"
	if dryRun {
		verb = "would write"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d files into the home, %d of them over files it had", verb, res.WrittenCount, res.OverwrittenCount)
	if res.SkippedCount > 0 {
		fmt.Fprintf(&b, "; skipped %d:", res.SkippedCount)
		for _, s := range res.Skipped[:min(len(res.Skipped), 10)] {
			fmt.Fprintf(&b, "\n%s: %s", s.Path, s.Reason)
		}
	}
	return b.String()
}

// execWriter runs the agent's binary as home-write, as the account's
// uid and gid with no other groups, reading the seed on its stdin and
// printing its result as JSON. An agent that isn't root writes only an
// account of its own uid.
func execWriter(self string) homeWriter { return execWriterWait(self, homeWriteWaits) }

// writeWaits are how long a home-write whose time is up has to end once it
// was asked to, and after which it is left.
type writeWaits struct{ asked, stays time.Duration }

// homeWriteWaits are the agent's own.
var homeWriteWaits = writeWaits{asked: askedWait, stays: writersWait}

// execWriterWait is execWriter with its own waits.
func execWriterWait(self string, w writeWaits) homeWriter {
	return func(ctx context.Context, a gen.AgentAccount, home string, dryRun bool, allow map[string]bool, r io.Reader) (homeseed.Result, error) {
		if self == "" {
			self = DefaultExecutable
		}
		args := []string{HomeWriteCommand, "--into", home}
		if dryRun {
			args = append(args, "--dry-run")
		}
		var extra []*os.File
		if allow != nil {
			// The paths it may overwrite go on a pipe, as its fd 3.
			paths := make([]string, 0, len(allow))
			for p := range allow {
				paths = append(paths, p)
			}
			pr, pw, err := os.Pipe()
			if err != nil {
				return homeseed.Result{}, err
			}
			go func() {
				_ = json.NewEncoder(pw).Encode(paths)
				_ = pw.Close()
			}()
			extra = []*os.File{pr}
			args = append(args, "--allow-fd", "3")
		}
		var res homeseed.Result
		err := runHomeWrite(ctx, w, "writing the home", self, a, home, args, r, extra, &res)
		return res, err
	}
}

// execRemover runs home-write as execWriter does, to remove files: the
// request goes on its stdin, so neither it nor its key is among the
// arguments.
func execRemover(self string) homeRemover { return execRemoverWait(self, homeWriteWaits) }

// execRemoverWait is execRemover with its own waits.
func execRemoverWait(self string, w writeWaits) homeRemover {
	return func(ctx context.Context, a gen.AgentAccount, home string, req homeseed.RemoveRequest) ([]homeseed.Removal, error) {
		if self == "" {
			self = DefaultExecutable
		}
		b, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		var res []homeseed.Removal
		err = runHomeWrite(ctx, w, "removing files from the home", self, a, home, []string{HomeWriteCommand, "--into", home, "--remove"}, bytes.NewReader(b), nil, &res)
		return res, err
	}
}

// errUnsaid is a home-write that started and ended without saying what
// it did, as one that was killed.
var errUnsaid = errors.New("the writer ended without saying what it wrote")

// runHomeWrite runs home-write with the arguments and reads the JSON it
// prints into res, also when it failed after it printed it. One that
// hasn't ended w.stays after ctx did is left (runWithin). what is what it
// does, for its errors. It closes extra, the files the writer gets.
func runHomeWrite(ctx context.Context, w writeWaits, what, self string, a gen.AgentAccount, home string, args []string, in io.Reader, extra []*os.File, res any) error {
	cmd := exec.CommandContext(ctx, self, args...) // #nosec G204 -- the agent's own binary, without a shell.
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "LANG=C.UTF-8"}
	cmd.Stdin = in
	cmd.ExtraFiles = extra
	out := &limitBuffer{max: maxWriterOutput}
	errOut := newTail(maxReportedError)
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = commandWait
	setProcessGroup(cmd)
	// It removes the file it was writing, and says what it wrote.
	askFirst(cmd, forAsked(w.asked))
	switch euid := os.Geteuid(); {
	case euid == 0:
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(a.Uid), Gid: uint32(a.Gid), Groups: []uint32{}} // #nosec G115 -- checked above 0.
	case euid != a.Uid:
		closeFiles(extra...)
		return fmt.Errorf("the agent runs as uid %d, so it can't write uid %d's home", euid, a.Uid)
	}
	err := runWithin(ctx, runFiles(cmd, extra...), w.stays)
	if errors.Is(err, errStays) {
		return fmt.Errorf("%s: %w", what, &staysError{also: []error{errUnsaid, ctx.Err()}})
	}
	if err != nil {
		if json.Unmarshal(out.Bytes(), res) != nil && cmd.Process != nil {
			err = fmt.Errorf("%w: %w", errUnsaid, err)
		}
		return &outputError{err: fmt.Errorf("%s: %w", what, err), output: errOut.String()}
	}
	if err := json.Unmarshal(out.Bytes(), res); err != nil {
		return fmt.Errorf("%s: reading what it did: %w: %w", what, errUnsaid, err)
	}
	return nil
}

// limitBuffer keeps the first max bytes written to it.
type limitBuffer struct {
	bytes.Buffer
	max int
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.Len(); room > 0 {
		l.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// seedFetch reads a JSON answer with the identity the agent's tunnel
// opened with.
func (a *Agent) seedFetch(ctx context.Context, path string, out any, limit int64) error {
	id := a.seedID.Load()
	if id == nil {
		return errors.New("the agent has no identity yet")
	}
	return a.do(ctx, http.MethodGet, path, &id.Cert, nil, out, limit)
}

// seedDownload copies a body into w, refusing more than limit bytes.
func (a *Agent) seedDownload(ctx context.Context, path string, w io.Writer, limit int64) error {
	id := a.seedID.Load()
	if id == nil {
		return errors.New("the agent has no identity yet")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url+path, nil)
	if err != nil {
		return err
	}
	tr := &http.Transport{TLSClientConfig: tlsConfig(a.trust.pool(), a.clock.Now, &id.Cert), DialContext: a.dial, DisableKeepAlives: true,
		TLSHandshakeTimeout: tunnel.HandshakeTimeout, ResponseHeaderTimeout: tunnel.ResponseTimeout}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: tunnel.NoRedirects}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
		return responseError(resp, data)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit))
	if err == nil && n >= limit {
		err = errors.New("the answer is larger than " + strconv.FormatInt(limit-1, 10) + " bytes")
	}
	return err
}

// homeApply answers a home_apply stream (§7.9.2.1): what the owner's
// seed would write, or, with the preview a confirmation holds to, the
// seed written into their home, for the account of the agent's last
// plan. A confirmed apply works out again what it overwrites: when that
// is what the preview showed, it writes the seed; otherwise it
// overwrites only the files the preview listed, and skips the rest. An
// apply that writes ends before a stop's final push, as a run of the
// dotfiles does (startDotfiles).
func (a *Agent) homeApply(ctx context.Context, prev *homeseed.Preview) (homeseed.Result, error) {
	acct := a.account.Load()
	if acct == nil || acct.Login == "" {
		return homeseed.Result{}, errors.New("the server has no owner's account yet")
	}
	if prev != nil {
		wctx, ended, err := a.startWriting(ctx)
		if err != nil {
			return homeseed.Result{}, err
		}
		defer ended()
		ctx = wctx
		if err := a.homeThere(ctx); err != nil {
			return homeseed.Result{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, homeSeedTimeout)
	defer cancel()
	res, err := applyPreviewed(ctx, a.boot.steps.seeder, *acct, prev)
	if err != nil && errors.Is(context.Cause(ctx), errStopping) {
		err = fmt.Errorf("%w, so the apply was ended and may have written only some of the files", errStopping)
	}
	return res, err
}

// applyPreviewed is homeApply for the seeder.
func applyPreviewed(ctx context.Context, h *homeSeeder, acct gen.AgentAccount, prev *homeseed.Preview) (homeseed.Result, error) {
	if prev == nil {
		return h.apply(ctx, acct, true, nil)
	}
	// The seed is downloaded once, for the dry run and the write.
	p, err := h.prepare(ctx, acct)
	if err != nil {
		return homeseed.Result{}, err
	}
	defer p.close()
	now, err := h.writeSeed(ctx, acct, p, true, nil)
	if err != nil {
		return homeseed.Result{}, err
	}
	var allow map[string]bool
	if now.OverwriteDigest != prev.OverwriteDigest {
		allow = prev.Allow()
	}
	return h.writeSeed(ctx, acct, p, false, allow)
}

// serveHomeApply answers a home_apply stream: it accepts it, reads the
// preview a confirmation holds to, applies the seed and writes its
// answer.
func serveHomeApply(ctx context.Context, h tunnel.Header, s *tunnel.Stream,
	apply func(ctx context.Context, prev *homeseed.Preview) (homeseed.Result, error)) {
	defer func() { _ = s.Close() }()
	if err := s.Accept(); err != nil {
		return
	}
	var ans tunnel.HomeApplyAnswer
	var prev *homeseed.Preview
	var err error
	if h.Confirm {
		prev = &homeseed.Preview{}
		err = json.NewDecoder(io.LimitReader(s, tunnel.MaxHomeApplyRequest)).Decode(prev)
		if err != nil {
			err = fmt.Errorf("reading the preview to confirm: %w", err)
		}
	}
	var res homeseed.Result
	if err == nil {
		res, err = apply(ctx, prev)
	}
	if err != nil {
		ans.Error = keepStart(strings.ReplaceAll(detail(err), "\n", " "), maxReportedError)
	} else {
		ans.Result = res
	}
	b, _ := json.Marshal(ans)
	_, _ = s.Write(b)
}
