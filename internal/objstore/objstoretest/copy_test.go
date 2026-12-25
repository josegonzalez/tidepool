package objstoretest_test

import (
	"testing"

	"github.com/josegonzalez/tidepool/internal/objstore"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
)

func TestFakeCopy(t *testing.T) {
	t.Parallel()
	f := objstoretest.New(t, nil)
	c, err := objstore.New(f.Config(), nil, f.HTTP())
	if err != nil {
		t.Fatal(err)
	}
	f.Put("a", []byte("hello"))
	if err := c.Copy(t.Context(), "a", "b"); err != nil {
		t.Fatal(err)
	}
	if b, ok := f.Get("b"); !ok || string(b) != "hello" {
		t.Errorf("b = %q, %v", b, ok)
	}
	// A source that is gone is 404, as S3 answers.
	if err := c.Copy(t.Context(), "gone", "c"); err == nil {
		t.Error("a copy of a missing object succeeded")
	}
}
