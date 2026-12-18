package audit

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

type requestIDKey struct{}

// router serves test routes behind the middleware, with the client
// address and request ID read as the server reads them.
func (h *harness) router(t *testing.T) http.Handler {
	t.Helper()
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx := context.WithValue(req.Context(), requestIDKey{}, req.Header.Get("X-Request-Id"))
			next.ServeHTTP(w, req.WithContext(ctx))
		})
	})
	r.Use(h.rec.Middleware(MiddlewareOptions{
		ClientIP:  func(r *http.Request) string { return "203.0.113.5" },
		RequestID: func(ctx context.Context) string { id, _ := ctx.Value(requestIDKey{}).(string); return id },
	}))
	r.Post("/things/{id}/tx", func(w http.ResponseWriter, req *http.Request) {
		err := h.store.Tx(req.Context(), func(tx *sql.Tx) error {
			return h.rec.RecordTx(req.Context(), tx, Entry{Action: "thing.update", Target: Target{Type: "thing", ID: chi.URLParam(req, "id")}})
		})
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	r.Post("/things/{id}/tx-then-fail", func(w http.ResponseWriter, req *http.Request) {
		_ = h.store.Tx(req.Context(), func(tx *sql.Tx) error {
			if err := h.rec.RecordTx(req.Context(), tx, Entry{Action: "thing.update", Target: Target{Type: "thing", ID: "t"}}); err != nil {
				return err
			}
			return context.Canceled
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":"conflict","message":"no"}}`))
	})
	r.Patch("/things/{id}", func(w http.ResponseWriter, req *http.Request) {
		ctx := WithActor(req.Context(), Actor{Kind: KindUser, ID: "u1", Name: "vera"})
		if !InWriteRequest(ctx) {
			t.Error("InWriteRequest = false in a write request")
		}
		Annotate(ctx, "thing.rename", Target{Type: "thing", ID: chi.URLParam(req, "id")}, map[string]any{"via": "api"})
		SetChange(ctx, map[string]any{"name": "a", "password": "x"}, map[string]any{"name": "b", "password": "y"})
		if got := RequestFrom(ctx); got.ClientIP != "203.0.113.5" || got.ID != "rid-1" {
			t.Errorf("RequestFrom = %+v", got)
		}
		if got := RequestFrom(ctx).Pattern; got != "PATCH /things/{id}" {
			t.Errorf("Pattern = %q", got)
		}
	})
	r.Post("/things/{id}/record", func(w http.ResponseWriter, req *http.Request) {
		if err := h.rec.Record(req.Context(), Entry{Action: "thing.poke", Target: Target{Type: "thing", ID: chi.URLParam(req, "id")}}); err != nil {
			t.Error(err)
		}
	})
	r.Put("/plain", func(w http.ResponseWriter, req *http.Request) {})
	r.Delete("/skip", func(w http.ResponseWriter, req *http.Request) { Skip(req.Context()) })
	r.Post("/soft-fail", func(w http.ResponseWriter, req *http.Request) { Fail(req.Context(), "provider said no") })
	r.Post("/missing", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"` + strings.Repeat("x", 2*maxErrorBody) + `"}}`))
	})
	r.Post("/bad-body", func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("not json"))
	})
	r.Post("/panic", func(w http.ResponseWriter, req *http.Request) { panic("boom") })
	r.Get("/read", func(w http.ResponseWriter, req *http.Request) {
		if InWriteRequest(req.Context()) {
			t.Error("InWriteRequest = true in a read")
		}
		if got := RequestFrom(req.Context()); got.ClientIP != "203.0.113.5" || got.Pattern != "GET /read" {
			t.Error("a read has no request info")
		}
	})
	return r
}

func serve(h http.Handler, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Request-Id", "rid-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMiddlewareRecordsWrites(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	r := h.router(t)
	serve(r, http.MethodPost, "/things/a/tx")
	serve(r, http.MethodPatch, "/things/b")
	serve(r, http.MethodPut, "/plain")
	serve(r, http.MethodDelete, "/skip")
	serve(r, http.MethodGet, "/read")
	serve(r, http.MethodPost, "/nowhere")
	// Record inside a write request marks it recorded, as RecordTx does.
	serve(r, http.MethodPost, "/things/c/record")
	evs := h.all(t)
	if got := actions(evs); got != "thing.poke,PUT /plain,thing.rename,thing.update" {
		t.Fatalf("entries = %s", got)
	}
	plain, rename, tx := evs[1], evs[2], evs[3]
	if plain.Request != "PUT /plain" || plain.Status != 200 || plain.Actor != anonymous || plain.ClientIP != "203.0.113.5" || plain.RequestID != "rid-1" {
		t.Errorf("plain = %+v", plain)
	}
	if rename.Actor.Name != "vera" || rename.Target.ID != "b" || rename.Request != "PATCH /things/{id}" ||
		rename.Details != `{"after":{"name":"b"},"before":{"name":"a"},"via":"api"}` {
		t.Errorf("rename = %+v", rename)
	}
	if tx.Request != "POST /things/{id}/tx" || tx.Target.ID != "a" || tx.Status != 0 {
		t.Errorf("tx entry = %+v", tx)
	}
}

func TestMiddlewareRecordsFailures(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	r := h.router(t)
	serve(r, http.MethodPost, "/things/a/tx-then-fail")
	serve(r, http.MethodPost, "/soft-fail")
	serve(r, http.MethodPost, "/missing")
	serve(r, http.MethodPost, "/bad-body")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		serve(r, http.MethodPost, "/panic")
	}()
	h.rec.Flush()
	got := map[string]Event{}
	for _, ev := range h.all(t) {
		if ev.Outcome != OutcomeFailure {
			t.Errorf("not a failure: %+v", ev)
		}
		got[ev.Request] = ev
	}
	if len(got) != 5 {
		t.Fatalf("entries = %+v", got)
	}
	if ev := got["POST /things/{id}/tx-then-fail"]; ev.Action != "thing.update" || ev.Status != 409 || ev.ErrorCode != "conflict" {
		t.Errorf("rolled back = %+v", ev)
	}
	if ev := got["POST /soft-fail"]; ev.Status != 200 || ev.ErrorCode != "" || ev.Details != `{"error":"provider said no"}` {
		t.Errorf("soft failure = %+v", ev)
	}
	if ev := got["POST /missing"]; ev.ErrorCode != "" || ev.Status != 404 {
		// The body is over the cap, so its code can't be read.
		t.Errorf("missing = %+v", ev)
	}
	if ev := got["POST /bad-body"]; ev.ErrorCode != "" || ev.Status != 400 {
		t.Errorf("bad body = %+v", ev)
	}
	if ev := got["POST /panic"]; ev.Status != 500 {
		t.Errorf("panic = %+v", ev)
	}
}

func TestMiddlewareWithoutOptions(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	r := chi.NewRouter()
	r.Use(h.rec.Middleware(MiddlewareOptions{}))
	r.Post("/x", func(http.ResponseWriter, *http.Request) {})
	serve(r, http.MethodPost, "/x")
	// Without a router's route context nothing is recorded either.
	h.rec.Middleware(MiddlewareOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/y", nil))
	evs := h.all(t)
	if len(evs) != 1 || evs[0].ClientIP != "" || evs[0].RequestID != "" {
		t.Errorf("entries = %+v", evs)
	}
}

func TestMiddlewareLogsAFailedWrite(t *testing.T) {
	t.Parallel()
	h := newHarness(t, Options{})
	r := h.router(t)
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	serve(r, http.MethodPut, "/plain")
	if !strings.Contains(h.logs.String(), "recording a request failed") {
		t.Errorf("logs = %s", h.logs)
	}
}

func TestCappedErrorCode(t *testing.T) {
	t.Parallel()
	var c capped
	_, _ = c.Write([]byte(`{"error":{"code":" forbidden ","message":"m"}}`))
	if got := c.errorCode(); got != "forbidden" {
		t.Errorf("errorCode = %q", got)
	}
}
