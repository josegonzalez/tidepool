package search

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/query"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// benchRecordings is the most sessions a search lists in one page.
const benchRecordings = 200

// BenchmarkSearchAtTheCaps searches a page of recordings that each hold
// the most text indexed, with the costliest query the language allows:
// eight two-letter prefixes, which match nearly every chunk, and a word.
// list lists a page, as the API does; page reads the page's snippets,
// and session one recording's matches, as the player does.
func BenchmarkSearchAtTheCaps(b *testing.B) {
	f := newFixture(b)
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(1, 2))
	vocab := make([]string, 20000)
	for i := range vocab {
		w := make([]byte, 3+rng.IntN(8))
		for j := range w {
			w[j] = byte('a' + rng.IntN(26))
		}
		vocab[i] = string(w)
	}
	var ids []string
	for r := range benchRecordings {
		id := f.session(fmt.Sprintf("s%03d", r), recording.PolicyOutput, cast(), time.Minute)
		ids = append(ids, id)
		out := newChunker(outputChunk, MaxOutput)
		for line := 0; !out.full; line++ {
			var sb strings.Builder
			for sb.Len() < 80 {
				sb.WriteString(vocab[rng.IntN(len(vocab))])
				sb.WriteByte(' ')
			}
			out.line(float64(line), sb.String())
		}
		if err := f.x.write(ctx, id, Text{Output: out.done(), OutputBytes: out.total, Truncated: true}); err != nil {
			b.Fatal(err)
		}
	}
	// The database's size for a recording at the caps: its text and its
	// index, as SQLite stores them.
	var size int64
	if err := f.st.ReadDB().QueryRow(`SELECT coalesce(sum(pgsize), 0) FROM dbstat WHERE name LIKE 'recording_text%'`).
		Scan(&size); err != nil {
		b.Fatal(err)
	}
	b.Logf("%.2f MiB of text and index per recording", float64(size)/benchRecordings/(1<<20))
	for _, q := range []string{
		"aa* OR be* OR co* OR de* OR ex* OR fo* OR ge* OR ha*",
		vocab[5],
	} {
		c, err := Schema.Compile(q)
		if err != nil {
			b.Fatal(err)
		}
		n, _ := query.Parse(q)
		expr := Schema.Highlights(n)
		name := strings.Fields(q)[0]
		b.Run(name+"/list", func(b *testing.B) {
			for b.Loop() {
				list, err := f.svc.List(ctx, recording.Filter{Where: c.Where, Args: c.Args, Limit: benchRecordings + 1})
				if err != nil || len(list) == 0 {
					b.Fatal(len(list), err)
				}
			}
		})
		b.Run(name+"/page", func(b *testing.B) {
			for b.Loop() {
				if _, err := f.x.Snippets(ctx, ids, expr, 3); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/session", func(b *testing.B) {
			for b.Loop() {
				if _, err := f.x.Snippets(ctx, ids[:1], expr, 200); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
