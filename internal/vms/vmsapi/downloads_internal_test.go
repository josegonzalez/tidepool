package vmsapi

import "testing"

// TestDownloadsLimit: an agent downloads MaxArchiveDownloads archives
// at once; another agent isn't held up by it.
func TestDownloadsLimit(t *testing.T) {
	t.Parallel()
	d := &downloads{n: map[string]int{}}
	var releases []func()
	for range MaxArchiveDownloads {
		release, ok := d.take("vm1")
		if !ok {
			t.Fatal("a download under the limit was refused")
		}
		releases = append(releases, release)
	}
	if _, ok := d.take("vm1"); ok {
		t.Error("a download past the limit was taken")
	}
	if release, ok := d.take("vm2"); !ok {
		t.Error("another agent's download was refused")
	} else {
		release()
	}
	for _, r := range releases {
		r()
	}
	if len(d.n) != 0 {
		t.Errorf("counts left = %v", d.n)
	}
}
