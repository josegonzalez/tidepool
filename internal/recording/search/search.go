// Package search indexes recordings for text search and searches them
// (PRD §7.30.1). When a session ends with its recording on disk, the
// recording service hands its id to EnqueueTx in the transaction that
// ends it, and a recording.index job reads the file, takes its text
// (Extract) and writes it to the recording_text FTS5 table in chunks,
// numbered from its recording_docs row. Backfill queues the recordings on
// disk that aren't indexed yet, at start. Reindex indexes a recording
// from another reader, for an archived one fetched back from the archive.
//
// Schema is the search language's fields for sessions (internal/query):
// metadata, and full text, where free text matches output or command
// lines. Snippets reads the chunks a query matches, with the matched
// words marked. A recording's text is deleted with it by the database's
// triggers (migration 0038).
package search

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/query"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/store"
)

// JobKind is the job that indexes a recording.
const JobKind = "recording.index"

// Timeout is how long a search may take by default; past it, the search
// is stopped and answered with ErrTimeout, so a costly one doesn't hold
// a database reader.
const Timeout = 10 * time.Second

// ErrTimeout is a search stopped at its timeout.
var ErrTimeout = errors.New("search: the search took too long")

// TimeoutMessage says why a search stopped, for people.
const TimeoutMessage = "The search took longer than 10 seconds and was stopped. Search for longer words, fewer words ending in *, or a shorter time."

// docShift is how far a doc is shifted in its chunks' rowids.
const docShift = 65536

// textMatch is the condition of a full-text leaf over the session list's
// aliases: the recordings with a chunk the MATCH expression matches.
const textMatch = `r.id IN (SELECT d.recording_id FROM recording_docs d WHERE d.doc IN
	(SELECT rowid / 65536 FROM recording_text WHERE recording_text MATCH ?))`

// Schema is the search language for sessions (PRD §7.30.1, §13.4).
var Schema = query.Schema{
	Fields: map[string]query.Field{
		"user":      {Column: "u.username"},
		"user_id":   {Column: "s.user_id"},
		"server":    {Column: "s.target_name"},
		"server_id": {Column: "s.target_id"},
		"template":  {Column: "(SELECT t.name FROM templates t WHERE t.id = v.template_id)"},
		"kind":      {Column: "s.kind"},
		"path":      {Column: "s.path"},
		"command":   {Column: "s.command"},
		"login":     {Column: "s.login"},
		"ip":        {Column: "s.client_addr"},
		"reason":    {Column: "s.end_reason"},
		"policy":    {Column: "r.policy", Aliases: map[string]string{"output+input": recording.PolicyOutputInput}},
		"held": {Column: "CASE WHEN r.legal_hold = 1 THEN 'true' WHEN r.id IS NOT NULL THEN 'false' END",
			Aliases: map[string]string{"yes": "true", "no": "false"}},
		"exit":     {Column: "s.exit_status", Kind: query.Number},
		"duration": {Column: "CAST(ROUND((julianday(s.ended_at) - julianday(s.started_at)) * 86400) AS INTEGER)", Kind: query.Number},
		"output":   {Column: textMatch, Kind: query.FullText, Match: "output"},
		"commands": {Column: textMatch, Kind: query.FullText, Match: "commands"},
		"cmd":      {Column: textMatch, Kind: query.FullText, Match: "commands"},
	},
	FreeMatch:        textMatch,
	FreeMatchColumns: "{output commands}",
}

// Options configures an Index.
type Options struct {
	Store *store.Store
	// Sessions reads sessions and opens recordings. Required.
	Sessions *recording.Service
	// Queue runs the index jobs. Required.
	Queue  *jobs.Queue
	Clock  clock.Clock
	Logger *slog.Logger
	// Timeout bounds a search (Bound); Timeout when 0.
	Timeout time.Duration
}

// Index keeps the search index.
type Index struct {
	o   Options
	clk clock.Clock
	log *slog.Logger
}

// New returns an Index and registers its job with the queue.
func New(o Options) (*Index, error) {
	if o.Store == nil || o.Sessions == nil || o.Queue == nil {
		return nil, errors.New("search: Store, Sessions and Queue are required")
	}
	x := &Index{o: o, clk: o.Clock, log: o.Logger}
	if x.clk == nil {
		x.clk = clock.New()
	}
	if x.log == nil {
		x.log = slog.New(slog.DiscardHandler)
	}
	if x.o.Timeout <= 0 {
		x.o.Timeout = Timeout
	}
	o.Queue.Register(JobKind, x.handle, jobs.Concurrency(1))
	return x, nil
}

// Bound returns ctx bounded by the search timeout, for the queries of
// one search, and its cancel function. A nil Index bounds nothing.
func (x *Index) Bound(ctx context.Context) (context.Context, context.CancelFunc) {
	if x == nil {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, x.o.Timeout)
}

// TimedOut returns ErrTimeout when err comes from a search that ctx's
// deadline stopped, and err otherwise.
func TimedOut(ctx context.Context, err error) error {
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	return err
}

type payload struct {
	RecordingID string `json:"recording_id"`
}

// EnqueueTx queues the recording for indexing inside tx, for
// recording.Options.Finished.
func (x *Index) EnqueueTx(ctx context.Context, tx *sql.Tx, recordingID string) error {
	_, _, err := x.o.Queue.EnqueueTx(ctx, tx, JobKind, payload{RecordingID: recordingID}, jobs.DedupeKey(recordingID))
	return err
}

// Backfill queues every recording on disk that isn't indexed yet: those
// made before search, and any whose job was lost.
func (x *Index) Backfill(ctx context.Context) (int, error) {
	rows, err := x.o.Store.ReadDB().QueryContext(ctx, `SELECT id FROM recordings WHERE state = ? AND indexed_at IS NULL
		ORDER BY id`, recording.StateLocal)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, _, err := x.o.Queue.Enqueue(ctx, JobKind, payload{RecordingID: id}, jobs.DedupeKey(id)); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func (x *Index) handle(ctx context.Context, job jobs.Job) error {
	var p payload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	return x.Index(ctx, p.RecordingID)
}

// Index indexes a recording from its file on disk. A recording that is
// gone, or not on disk, is skipped.
func (x *Index) Index(ctx context.Context, recordingID string) error {
	sess, err := x.o.Sessions.ByRecording(ctx, recordingID)
	if errors.Is(err, recording.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	f, err := x.o.Sessions.OpenFile(*sess.Recording)
	if errors.Is(err, recording.ErrNotReady) {
		x.log.Info("search: a recording isn't on disk to index", slog.String("recording", recordingID))
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return x.index(ctx, sess, f)
}

// Reindex indexes a recording from r, its asciicast as fetched back from
// the archive (§7.16), replacing what it had. A recording that is gone
// is skipped.
func (x *Index) Reindex(ctx context.Context, recordingID string, r io.Reader) error {
	sess, err := x.o.Sessions.ByRecording(ctx, recordingID)
	if errors.Is(err, recording.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return x.index(ctx, sess, r)
}

func (x *Index) index(ctx context.Context, sess recording.Session, r io.Reader) error {
	rec := sess.Recording
	text, err := Extract(r, rec.Policy == recording.PolicyOutputInput, sess.Command)
	if err != nil {
		return err
	}
	// Only the kept start of a long command line can be searched.
	text.Truncated = text.Truncated || sess.CommandBytes > 0
	return x.write(ctx, rec.ID, text)
}

// write replaces a recording's text in one transaction.
func (x *Index) write(ctx context.Context, recordingID string, text Text) error {
	now := x.clk.Now().UTC()
	return x.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recording_docs WHERE recording_id = ?`, recordingID); err != nil {
			return err
		}
		var state string
		err := tx.QueryRowContext(ctx, `SELECT state FROM recordings WHERE id = ?`, recordingID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && state == recording.StateDeleted) {
			// Deleted while it was read: its text goes with it.
			return nil
		}
		if err != nil {
			return err
		}
		var doc int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO recording_docs (recording_id, indexed_at, output_bytes, commands_bytes,
			output_chunks, truncated) VALUES (?, ?, ?, ?, ?, ?) RETURNING doc`, recordingID, now, text.OutputBytes,
			text.CommandsBytes, len(text.Output), text.Truncated).Scan(&doc); err != nil {
			return err
		}
		n := int64(0)
		for _, col := range []struct {
			chunks []Chunk
			output bool
		}{{text.Output, true}, {text.Commands, false}} {
			for _, c := range col.chunks {
				out, cmds := c.Text, ""
				if !col.output {
					out, cmds = "", c.Text
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO recording_text (rowid, output, commands, at) VALUES (?, ?, ?, ?)`,
					doc*docShift+n, out, cmds, c.At); err != nil {
					return err
				}
				n++
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE recordings SET indexed_at = ? WHERE id = ?`, now, recordingID)
		return err
	})
}

// Part is a piece of a snippet, a matched word or phrase when Hit is set.
type Part struct {
	Text string
	Hit  bool
}

// Match is one chunk a search matched.
type Match struct {
	// Source is "output" or "commands".
	Source string
	// At is the chunk's first event time, in seconds from the
	// recording's start.
	At    float64
	Parts []Part
}

// Result is what a search found in one recording.
type Result struct {
	// Truncated is set when the recording had more text than was
	// indexed.
	Truncated bool
	Matches   []Match
}

// Snippet markers: control characters the indexed text never holds.
const (
	markStart = "\x02"
	markEnd   = "\x03"
)

// snippetTokens is how many words a snippet shows around its match.
const snippetTokens = 24

// snippetsSQL reads the first chunks in time of a set of docs that a
// MATCH expression matches, at most a number of them per doc, in time
// order, with a snippet of each, in one query that reads little of the
// index however much the expression matches. A doc's output chunks are
// numbered in time order and its command chunks after them, so the
// first chunks in time are among the first by rowid of each: hits
// finds those from the index alone, firsts reads their times to keep
// the first in time, and only those are read for snippets.
const snippetsSQL = `WITH hits AS (
	SELECT t.rowid AS id,
		ROW_NUMBER() OVER (PARTITION BY d.doc, t.rowid - d.doc * 65536 < d.output_chunks ORDER BY t.rowid) AS n
	FROM recording_text t CROSS JOIN recording_docs d ON d.doc = t.rowid / 65536
	WHERE recording_text MATCH ? AND t.rowid BETWEEN ? AND ? AND d.doc IN (SELECT value FROM json_each(?))
), firsts AS (
	SELECT rowid AS id, ROW_NUMBER() OVER (PARTITION BY rowid / 65536 ORDER BY at, rowid) AS n
	FROM recording_text WHERE rowid IN (SELECT id FROM hits WHERE n <= ?)
)
SELECT rowid / 65536, at, output != '', snippet(recording_text, -1, ?, ?, '…', ?)
FROM recording_text
WHERE recording_text MATCH ? AND rowid BETWEEN ? AND ? AND +rowid IN (SELECT id FROM firsts WHERE n <= ?)
ORDER BY rowid / 65536, at, rowid`

// Snippets returns, for each of the recordings that is indexed, up to
// per chunks that expr, an FTS5 expression such as
// query.Schema.Highlights gives, matches, in time order, with the
// matched words marked. It reads them all in one query.
func (x *Index) Snippets(ctx context.Context, recordingIDs []string, expr string, per int) (map[string]Result, error) {
	out := map[string]Result{}
	if len(recordingIDs) == 0 || expr == "" {
		return out, nil
	}
	db := x.o.Store.ReadDB()
	ids, err := json.Marshal(recordingIDs)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT recording_id, doc, truncated FROM recording_docs
		WHERE recording_id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return nil, err
	}
	byDoc := map[int64]string{}
	var docs []int64
	for rows.Next() {
		var id string
		var doc int64
		res := Result{Matches: []Match{}}
		if err := rows.Scan(&id, &doc, &res.Truncated); err != nil {
			_ = rows.Close()
			return nil, err
		}
		byDoc[doc] = id
		docs = append(docs, doc)
		out[id] = res
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(docs) == 0 {
		return out, nil
	}
	lo, hi := docs[0], docs[0]
	for _, d := range docs {
		lo, hi = min(lo, d), max(hi, d)
	}
	docsJSON, err := json.Marshal(docs)
	if err != nil {
		return nil, err
	}
	rows, err = db.QueryContext(ctx, snippetsSQL, expr, lo*docShift, hi*docShift+docShift-1, string(docsJSON), per,
		markStart, markEnd, snippetTokens, expr, lo*docShift, hi*docShift+docShift-1, per)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var doc int64
		var m Match
		var output bool
		var snip string
		if err := rows.Scan(&doc, &m.At, &output, &snip); err != nil {
			return nil, err
		}
		m.Source = "commands"
		if output {
			m.Source = "output"
		}
		m.Parts = parts(snip)
		id := byDoc[doc]
		res := out[id]
		res.Matches = append(res.Matches, m)
		out[id] = res
	}
	return out, rows.Err()
}

// parts splits a snippet at its markers.
func parts(s string) []Part {
	var out []Part
	hit := false
	for s != "" {
		mark := markStart
		if hit {
			mark = markEnd
		}
		i := strings.Index(s, mark)
		if i < 0 {
			i = len(s)
		}
		if i > 0 {
			out = append(out, Part{Text: s[:i], Hit: hit})
		}
		if i == len(s) {
			break
		}
		s, hit = s[i+len(mark):], !hit
	}
	return out
}
