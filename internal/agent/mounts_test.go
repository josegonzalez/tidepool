package agent

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// testMountInfo lists / and the two volumes' mounts, the data volume's
// path with a space, as mountinfo escapes it.
const testMountInfo = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 22 8:16 / /home/ada rw,relatime shared:20 - ext4 /dev/sdb rw
41 22 8:32 / /work\040space rw,relatime shared:21 - ext4 /dev/sdc rw
short line
`

var (
	testAccount = gen.AgentAccount{Login: "ada", Uid: 1001, Gid: 1001}
	testVolumes = []gen.AgentVolume{{Kind: gen.AgentVolumeKindHome, MountPath: "/home/ada"},
		{Kind: gen.AgentVolumeKindData, MountPath: "/work space"}}
)

func TestMountsStep(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(mountInfo, testMountInfo)
	m.Exec("/usr/bin/chown")
	m.Exec("/usr/bin/chmod")
	out, err := s.mounts(t.Context(), testAccount, testVolumes)
	if err != nil {
		t.Fatal(err)
	}
	if out != "mounted home at /home/ada, data at /work space for uid 1001" {
		t.Errorf("out = %q", out)
	}
	want := []string{"chown -h 1001:1001 /home/ada", "chmod 0700 /home/ada", "chown -h 1001:1001 /work space", "chmod 0755 /work space"}
	if got := m.Ran(); !slices.Equal(got, want) {
		t.Errorf("ran %q", got)
	}
}

func TestMountsStepRefuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		account gen.AgentAccount
		vols    []gen.AgentVolume
		setup   func(s steps, write func(p, c string), exec func(p string))
		want    string
	}{
		{name: "no uid", account: gen.AgentAccount{Login: "ada"}, want: "no uid and gid"},
		{name: "no mountinfo", account: testAccount, setup: func(steps, func(p, c string), func(p string)) {}, want: "reading the mounts"},
		{name: "relative", account: testAccount, vols: []gen.AgentVolume{{Kind: "data", MountPath: "work"}}, want: "isn't a clean absolute path"},
		{name: "unclean", account: testAccount, vols: []gen.AgentVolume{{Kind: "data", MountPath: "/a/../b"}}, want: "isn't a clean absolute path"},
		{name: "root", account: testAccount, vols: []gen.AgentVolume{{Kind: "data", MountPath: "/"}}, want: "isn't a clean absolute path"},
		{name: "not mounted", account: testAccount, vols: []gen.AgentVolume{{Kind: "data", MountPath: "/workspace"}},
			want: "the data volume isn't mounted at /workspace"},
		{name: "no chown", account: testAccount, vols: testVolumes[:1], setup: func(_ steps, w func(p, c string), _ func(p string)) {
			w(mountInfo, testMountInfo)
		}, want: "chown isn't installed"},
		{name: "no chmod", account: testAccount, vols: testVolumes[:1], setup: func(_ steps, w func(p, c string), x func(p string)) {
			w(mountInfo, testMountInfo)
			x("/usr/bin/chown")
		}, want: "chmod isn't installed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			if tc.setup != nil {
				tc.setup(s, m.Write, m.Exec)
			} else {
				m.Write(mountInfo, testMountInfo)
			}
			if _, err := s.mounts(t.Context(), tc.account, tc.vols); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMountsStepCommandFails(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"chown", "chmod"} {
		s, m := newSteps(t)
		m.Write(mountInfo, testMountInfo)
		m.Exec("/usr/bin/chown")
		m.Exec("/usr/bin/chmod")
		m.Fail(name, errors.New("denied"), "")
		if _, err := s.mounts(t.Context(), testAccount, testVolumes); err == nil {
			t.Errorf("%s failing: no error", name)
		}
	}
}

func TestBooterRunsTheMountsStep(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Write(mountInfo, testMountInfo)
	b.m.Exec("/usr/bin/chown")
	b.m.Exec("/usr/bin/chmod")
	p := testPlan("r1", gen.Mounts)
	p.Volumes = &[]gen.AgentVolume{{Kind: gen.AgentVolumeKindHome, MountPath: "/home/ada"}}
	b.plan(t.Context(), p)
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	if got := b.wire.steps(); !slices.Equal(got, []string{"mounts started", "mounts succeeded"}) {
		t.Errorf("steps = %q", got)
	}
	if got := b.m.Ran(); !slices.Equal(got, []string{"chown -h 10000:10000 /home/ada", "chmod 0700 /home/ada"}) {
		t.Errorf("ran %q", got)
	}
	// A plan without volumes mounts nothing.
	b2 := newBooter(t)
	b2.m.Write(mountInfo, testMountInfo)
	b2.plan(t.Context(), testPlan("r1", gen.Mounts))
	b2.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	if got := b2.m.Ran(); len(got) != 0 {
		t.Errorf("ran %q", got)
	}
}

func TestUnescapeMount(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{`/a\040b`: "/a b", `/a\134b`: `/a\b`, `/a\04`: `/a\04`, `/a\999`: `/a\999`, "/plain": "/plain"} {
		if got := unescapeMount(in); got != want {
			t.Errorf("unescapeMount(%q) = %q, want %q", in, got, want)
		}
	}
}
