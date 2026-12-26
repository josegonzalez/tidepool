package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/homeseed"
)

// The secret files of refs that are gone (§7.19.2). The agent records
// each file the secrets step's writer said it wrote, with a digest of
// what it wrote, keyed with a key that never leaves the server, and
// removes one whose ref the plan no longer has only while the file
// still holds that: a file the owner made, changed or replaced is never
// removed. The removal runs as the owner, in the process that writes
// the home (home-write), and follows no link. The record is apart from
// the paths kept for masking (secretFilesState), which may name files
// whose write failed.

// secretKeyName is the file in the state folder with the digests' key.
const secretKeyName = "secret-files.key"

// secretKeySize is the key's size in bytes.
const secretKeySize = 32

// homeRemover removes from the account's home, whose path is home, the
// request's files that still hold what Tidepool wrote.
type homeRemover func(ctx context.Context, a gen.AgentAccount, home string, req homeseed.RemoveRequest) ([]homeseed.Removal, error)

// secretFilesState is secretFilesName's content.
type secretFilesState struct {
	UID int `json:"uid"`
	// Paths are where the secrets step's values are, or may be, and
	// SeedPaths the home seed's: what they hold is masked.
	Paths     []string `json:"paths"`
	SeedPaths []string `json:"seed_paths,omitempty"`
	// Written are the files the secrets step wrote and nothing of
	// Tidepool's wrote since, which it may remove.
	Written []homeseed.Owned `json:"written,omitempty"`
	// Pending are files it was about to write when its writer or the
	// agent died, which may be there.
	Pending []homeseed.Owned `json:"pending,omitempty"`
	// Mine are the targets, a variable or a file (secretTarget), that
	// one of the owner's refs last set, not the template's.
	Mine []string `json:"mine,omitempty"`
}

// owned are the files the step wrote, or may have.
func (st *secretFilesState) owned() []homeseed.Owned { return slices.Concat(st.Written, st.Pending) }

// forget takes the files gone reports off the record.
func (st *secretFilesState) forget(gone func(homeseed.Owned) bool) {
	st.Written, st.Pending = slices.DeleteFunc(st.Written, gone), slices.DeleteFunc(st.Pending, gone)
}

// saveSecretFiles writes the state, whole, or removes it when it names
// nothing, with fileMu held.
func (o *ownerSteps) saveSecretFiles(st secretFilesState) error {
	if o.stateDir == "" {
		return nil
	}
	name := filepath.Join(o.stateDir, secretFilesName)
	if len(st.Paths)+len(st.SeedPaths)+len(st.Written)+len(st.Pending)+len(st.Mine) == 0 {
		if err := os.Remove(name); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return replacePrivate(name, b)
}

// replacePrivate writes a file of mode 0600 in place of the one at p,
// whole: a crash leaves the old one or the new one.
func replacePrivate(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".new"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err := writePrivate(tmp, b)
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// secretKey is the digests' key, made when there is none, with fileMu
// held.
func (o *ownerSteps) secretKey() ([]byte, error) {
	name := filepath.Join(o.stateDir, secretKeyName)
	b, err := os.ReadFile(name) // #nosec G304 -- the agent's own file.
	if err == nil && len(b) == secretKeySize {
		return b, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, secretKeySize)
	_, _ = rand.Read(key)
	return key, replacePrivate(name, key)
}

// planSecretFiles records the files a secrets step is about to write,
// by their paths in the home, as pending, so that a writer or an agent
// that dies before it says what it wrote leaves none unrecorded.
// theirs are the targets the template's values take from the owner's
// refs. Nothing is written unless this succeeds.
func (o *ownerSteps) planSecretFiles(a gen.AgentAccount, values map[string][]byte, theirs []string) error {
	if o == nil || o.stateDir == "" {
		return nil
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	st := o.secretFilesState(a)
	key, err := o.secretKey()
	if err != nil {
		return err
	}
	for rel, v := range values {
		st.Paths = append(st.Paths, homePath(a, rel))
		f := homeseed.Owned{Path: homePath(a, rel), Digest: homeseed.Digest(key, v)}
		if !slices.Contains(st.Pending, f) {
			st.Pending = append(st.Pending, f)
		}
	}
	slices.Sort(st.Paths)
	st.Paths = slices.Compact(st.Paths)
	st.setMine(nil, theirs)
	return o.saveSecretFiles(st)
}

// setMine adds and takes off targets the owner's refs last set.
func (st *secretFilesState) setMine(add, drop []string) {
	st.Mine = slices.DeleteFunc(st.Mine, func(t string) bool { return slices.Contains(drop, t) })
	st.Mine = append(st.Mine, add...)
	slices.Sort(st.Mine)
	st.Mine = slices.Compact(st.Mine)
}

// noteMine records which targets (secretTarget) the owner's refs set
// now, and which the template's do.
func (o *ownerSteps) noteMine(a gen.AgentAccount, mine, theirs []string) error {
	if o == nil || o.stateDir == "" || len(mine)+len(theirs) == 0 {
		return nil
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	st := o.secretFilesState(a)
	had := slices.Clone(st.Mine)
	if st.setMine(mine, theirs); slices.Equal(had, st.Mine) {
		return nil
	}
	return o.saveSecretFiles(st)
}

// setLast reports whether one of the owner's refs last set the target.
func (o *ownerSteps) setLast(a gen.AgentAccount, target string) bool {
	if o == nil {
		return false
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	return slices.Contains(o.secretFilesState(a).Mine, target)
}

// noteSecretFiles records the files a secrets step wrote, by their
// paths in the home, and takes those that hold, or may hold, its values
// for masking, beside what is recorded already. mine are the targets of
// those written for the owner's refs. It is called whether or not the
// step then succeeds. said is whether the writer said what it wrote:
// then none of values, which it was given, is pending any more.
func (o *ownerSteps) noteSecretFiles(a gen.AgentAccount, values, written, holding map[string][]byte, mine []string, said bool) error {
	if o == nil {
		return nil
	}
	o.secretFiles(a)
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	for _, v := range holding {
		if maskable(v) && !slices.Contains(o.files[fromSecrets], string(v)) {
			o.files[fromSecrets] = append(o.files[fromSecrets], string(v))
		}
	}
	if o.stateDir == "" || !said {
		return nil
	}
	st := o.secretFilesState(a)
	key, err := o.secretKey()
	if err != nil {
		return err
	}
	now := make([]homeseed.Owned, 0, len(written))
	for rel, v := range written {
		now = append(now, homeseed.Owned{Path: homePath(a, rel), Digest: homeseed.Digest(key, v)})
	}
	replaced := func(f homeseed.Owned) bool {
		rel, ok := homeRel(a, f.Path)
		return ok && written[rel] != nil
	}
	st.Written = append(slices.DeleteFunc(st.Written, replaced), now...)
	st.Pending = slices.DeleteFunc(st.Pending, func(f homeseed.Owned) bool {
		rel, ok := homeRel(a, f.Path)
		v := values[rel]
		return replaced(f) || ok && v != nil && f.Digest == homeseed.Digest(key, v)
	})
	slices.SortFunc(st.Written, func(x, y homeseed.Owned) int { return strings.Compare(x.Path, y.Path) })
	st.setMine(mine, nil)
	return o.saveSecretFiles(st)
}

// homePath is a path in the account's home, whole.
func homePath(a gen.AgentAccount, rel string) string { return path.Join("/home/"+a.Login, rel) }

// homeRel is a path's place in the account's home, and whether it is in
// it.
func homeRel(a gen.AgentAccount, p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, "/home/"+a.Login+"/")
	return rel, ok && a.Login != ""
}

// seedWrote forgets the files a home seed wrote over, which are the
// seed's now and never the secrets step's to remove.
func (o *ownerSteps) seedWrote(a gen.AgentAccount, paths map[string]bool) {
	if o == nil || o.stateDir == "" {
		return
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	st := o.secretFilesState(a)
	n := len(st.owned())
	st.forget(func(f homeseed.Owned) bool {
		rel, ok := homeRel(a, f.Path)
		return ok && paths[rel]
	})
	if len(st.owned()) == n {
		return
	}
	if err := o.saveSecretFiles(st); err != nil {
		o.warn("recording the secret files failed", err)
	}
}

// warn logs a failure the step goes on after.
func (o *ownerSteps) warn(msg string, err error) {
	if o.log != nil {
		o.log.Warn("agent: "+msg, slog.String("error", err.Error()))
	}
}

// prunedFiles is what pruneSecretFiles did: the files removed, by their
// paths in the home, and a line for each it left or couldn't tell of.
type prunedFiles struct {
	removed []string
	notes   []string
	// err is why none could be removed.
	err error
}

// pruneSecretFiles removes the files the secrets step wrote for refs
// the plan no longer has, each only while it holds what the step wrote.
// One that is gone, or isn't Tidepool's any more, is forgotten; one it
// can't tell of, or can't remove, stays on the record for a later run.
// Nothing is removed from a network home, which other servers may use
// and write the same file into, each knowing only its own refs (§7.9.6).
// holding are the files that hold the step's values now, as
// noteSecretFiles takes them.
func (o *ownerSteps) pruneSecretFiles(ctx context.Context, p gen.AgentBootstrap, holding map[string][]byte) prunedFiles {
	var out prunedFiles
	if o == nil {
		return out
	}
	a, planned := p.Account, plannedFiles(p.Secrets)
	o.fileMu.Lock()
	st := o.secretFilesState(a)
	req := homeseed.RemoveRequest{}
	for _, f := range st.owned() {
		if rel, ok := homeRel(a, f.Path); ok && !planned[rel] {
			req.Files = append(req.Files, homeseed.Owned{Path: rel, Digest: f.Digest})
		}
	}
	var err error
	if len(req.Files) > 0 {
		req.Key, err = o.secretKey()
	}
	o.fileMu.Unlock()
	done := map[string]bool{}
	left := func(rel, why string) { out.notes = append(out.notes, "not removed "+rel+": "+why) }
	switch {
	case len(req.Files) == 0:
	case p.NetworkHome != nil:
		for _, f := range perPath(req.Files) {
			left(f.Path, "the home is a network home, which other servers may use")
		}
	default:
		var res []homeseed.Removal
		if err == nil {
			res, err = o.removeFiles(ctx, a, req)
		}
		if err != nil {
			out.err = err
			for _, f := range perPath(req.Files) {
				left(f.Path, strings.ReplaceAll(err.Error(), "\n", " "))
			}
			break
		}
		for _, r := range perFile(res) {
			switch r.Status {
			case homeseed.Removed:
				out.removed = append(out.removed, r.Path)
			case homeseed.Gone:
			case homeseed.Changed:
				left(r.Path, r.Reason)
			default:
				left(r.Path, r.Reason)
				continue
			}
			done[homePath(a, r.Path)] = true
		}
	}
	if err := o.forgetSecretFiles(a, done, userTargets(p.Secrets)); err != nil {
		out.notes = append(out.notes, "the record of the secret files couldn't be written: "+err.Error())
	}
	// What is masked from here on: the values held now, and those of
	// the files that stay.
	var kept []string
	for _, p := range st.Paths {
		rel, ok := homeRel(a, p)
		if ok && holding[rel] == nil && planned[rel] {
			kept = append(kept, p)
		}
	}
	for _, f := range st.owned() {
		if rel, ok := homeRel(a, f.Path); ok && holding[rel] == nil && !done[f.Path] {
			kept = append(kept, f.Path)
		}
	}
	if err := o.keepSecretFiles(a, fromSecrets, holding, kept); err != nil {
		o.warn("recording the secret files failed", err)
	}
	return out
}

// removeFiles asks the remover, within cleanTimeout.
func (o *ownerSteps) removeFiles(ctx context.Context, a gen.AgentAccount, req homeseed.RemoveRequest) ([]homeseed.Removal, error) {
	if o.remove == nil {
		return nil, errors.New("the agent can't remove files from the home")
	}
	ctx, cancel := context.WithTimeout(ctx, cleanTimeout)
	defer cancel()
	return o.remove(ctx, a, "/home/"+a.Login, req)
}

// perPath is files with each path once.
func perPath(files []homeseed.Owned) []homeseed.Owned {
	seen := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(files), func(f homeseed.Owned) bool {
		was := seen[f.Path]
		seen[f.Path] = true
		return was
	})
}

// perFile is what became of each path once. A path asked for with two
// digests, what was written last and what may have been since, is
// removed when either matched, and can't be told of when either
// couldn't.
func perFile(res []homeseed.Removal) []homeseed.Removal {
	rank := []string{homeseed.Gone, homeseed.Changed, homeseed.Unknown, homeseed.Removed}
	at := map[string]int{}
	var out []homeseed.Removal
	for _, r := range res {
		i, ok := at[r.Path]
		switch {
		case !ok:
			at[r.Path] = len(out)
			out = append(out, r)
		case slices.Index(rank, r.Status) > slices.Index(rank, out[i].Status):
			out[i] = r
		}
	}
	return out
}

// forgetSecretFiles takes the files off the record, and the targets
// that none of the owner's refs name any more.
func (o *ownerSteps) forgetSecretFiles(a gen.AgentAccount, done, targets map[string]bool) error {
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	st := o.secretFilesState(a)
	n := len(st.Mine)
	st.Mine = slices.DeleteFunc(st.Mine, func(t string) bool { return !targets[t] })
	if len(done) == 0 && len(st.Mine) == n {
		return nil
	}
	st.forget(func(f homeseed.Owned) bool { return done[f.Path] })
	return o.saveSecretFiles(st)
}

// wrote reports whether the record has the file, by its path in the
// home.
func (o *ownerSteps) wrote(a gen.AgentAccount, rel string) bool {
	if o == nil {
		return false
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	st := o.secretFilesState(a)
	return slices.ContainsFunc(st.owned(), func(f homeseed.Owned) bool { return f.Path == homePath(a, rel) })
}

// maxSeen bounds the values kept for masking once they were replaced,
// in bytes in all: the oldest are dropped first.
const maxSeen = 2 << 20

// remember keeps the values for masking (secretValues) after others
// take their place, as a command that started before may still print
// them. It is called before the new values are written, with both. Only
// this process keeps them.
func (o *ownerSteps) remember(a gen.AgentAccount, values []string) {
	if o == nil {
		return
	}
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	if o.seenUID != a.Uid {
		o.seen, o.seenUID = nil, a.Uid
	}
	for _, v := range values {
		if len(v) < minMasked {
			continue
		}
		o.seen = append(slices.DeleteFunc(o.seen, func(s string) bool { return s == v }), v)
	}
	size := 0
	for i := len(o.seen) - 1; i >= 0; i-- {
		if size += len(o.seen[i]); size > maxSeen {
			o.seen = slices.Clone(o.seen[i+1:])
			break
		}
	}
}

// seenValues are the values remembered for the account.
func (o *ownerSteps) seenValues(uid int) []string {
	o.fileMu.Lock()
	defer o.fileMu.Unlock()
	if o.seenUID != uid {
		return nil
	}
	return slices.Clone(o.seen)
}

// valuesSince are the account's secrets now and those a command started
// with, which it may print either of.
func (o *ownerSteps) valuesSince(a gen.AgentAccount, start []string) []string {
	out := slices.Clone(start)
	for _, v := range o.secretValues(a) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// secretFilesResult is what writing the secret files did.
type secretFilesResult struct {
	written int
	// replaced are the files among them that were there before.
	replaced []string
	skipped  []homeseed.Skip
}

// writeSecretFiles writes the files into the home, as the owner, and
// records those the writer says it wrote, even when it then failed.
// holding gets the files that hold the step's values, or, when the
// writer didn't say, may.
func (s steps) writeSecretFiles(ctx context.Context, a gen.AgentAccount, files []fetchedSecret, holding map[string][]byte) (secretFilesResult, error) {
	var out secretFilesResult
	if len(files) == 0 {
		return out, nil
	}
	if s.seeder == nil || s.seeder.write == nil {
		return out, errors.New("the agent can't write files into the home")
	}
	var seed strings.Builder
	st := homeseed.NewStream(&seed)
	values := map[string][]byte{}
	mine := map[string]bool{}
	var theirs []string
	for _, f := range files {
		if mine[*f.ref.File] = f.ref.Source.User; !f.ref.Source.User {
			theirs = append(theirs, secretTarget(f.ref))
		}
		if err := st.File(*f.ref.File, f.mode, f.value); err != nil {
			return out, fmt.Errorf("the secret %s: %w", secretName(f.ref.Source), err)
		}
		// Never nil, which stands for no such file.
		values[*f.ref.File] = append([]byte{}, f.value...)
	}
	if err := st.Close(); err != nil {
		return out, err
	}
	if err := s.owner.planSecretFiles(a, values, theirs); err != nil {
		return out, fmt.Errorf("recording the secret files: %w", err)
	}
	// A step has fewer files than a result lists (secrets.MaxRefs of
	// the template's and of the owner's), so its lists are whole.
	res, err := s.seeder.write(ctx, a, "/home/"+a.Login, false, nil, io.Reader(strings.NewReader(seed.String())))
	written := map[string][]byte{}
	var set []string
	for _, p := range res.Written {
		if v, ok := values[p]; ok {
			written[p] = v
			if mine[p] {
				set = append(set, "file:"+p)
			}
		}
	}
	for p, v := range values {
		if written[p] != nil || err != nil {
			holding[p] = v
		}
	}
	out.written, out.replaced, out.skipped = res.WrittenCount, res.Overwritten, res.Skipped
	rerr := s.owner.noteSecretFiles(a, values, written, holding, set, !errors.Is(err, errUnsaid))
	if err != nil {
		return out, fmt.Errorf("writing the secret files: %w", err)
	}
	if rerr != nil {
		return out, fmt.Errorf("recording the secret files: %w", rerr)
	}
	return out, nil
}

// unblocked are the files the writer skipped because a file since
// removed stood in place of one of their folders.
func unblocked(files []fetchedSecret, skipped []homeseed.Skip, removed []string) []fetchedSecret {
	var out []fetchedSecret
	for _, f := range files {
		p := *f.ref.File
		if slices.ContainsFunc(skipped, func(s homeseed.Skip) bool { return s.Path == p }) &&
			slices.ContainsFunc(removed, func(r string) bool { return strings.HasPrefix(p, r+"/") }) {
			out = append(out, f)
		}
	}
	return out
}
