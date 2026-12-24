package agent

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// mountInfo is where Linux lists the mounts the agent's process sees.
const mountInfo = "/proc/self/mountinfo"

// mounts is the mounts step (§7.4.1, §7.9): each home and data volume
// the provider mounted at its path (the create request named it) is
// checked to be a mount there, so nothing the user writes lands on the
// instance's own disk by mistake, and its root is given to the owner's
// uid and gid, a home mode 0700 and a data volume 0755. Files in a
// volume keep their owners, whose ids are the same on every server. It
// runs on every bootstrap run, so a start sets them up again.
func (s steps) mounts(ctx context.Context, a gen.AgentAccount, vols []gen.AgentVolume) (string, error) {
	if a.Uid <= 0 || a.Gid <= 0 {
		return "", fmt.Errorf("the account %q has no uid and gid to give the volumes", a.Login)
	}
	info, err := s.sys.ReadFile(mountInfo)
	if err != nil {
		return "", fmt.Errorf("reading the mounts: %w", err)
	}
	mounted := mountPoints(string(info))
	owner := strconv.Itoa(a.Uid) + ":" + strconv.Itoa(a.Gid)
	var done []string
	for _, v := range vols {
		p := v.MountPath
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.ContainsAny(p, "\n\r\x00") {
			return "", fmt.Errorf("the %s volume's mount path %q isn't a clean absolute path", v.Kind, p)
		}
		if !mounted[p] {
			return "", fmt.Errorf("the %s volume isn't mounted at %s; the provider must mount the volumes a create names", v.Kind, p)
		}
		mode := "0755"
		if v.Kind == gen.AgentVolumeKindHome {
			mode = "0700"
		}
		chown, err := s.sys.LookPath("chown")
		if err != nil {
			return "", fmt.Errorf("chown isn't installed: %w", err)
		}
		chmod, err := s.sys.LookPath("chmod")
		if err != nil {
			return "", fmt.Errorf("chmod isn't installed: %w", err)
		}
		// -h: a link someone put at the path is never followed.
		if err := s.run(ctx, chown, "-h", owner, p); err != nil {
			return "", err
		}
		if err := s.run(ctx, chmod, mode, p); err != nil {
			return "", err
		}
		done = append(done, fmt.Sprintf("%s at %s", v.Kind, p))
	}
	return "mounted " + strings.Join(done, ", ") + " for uid " + strconv.Itoa(a.Uid), nil
}

// mountPoints reads the mount points of a mountinfo file: the fifth
// field of each line, with its octal escapes (\040 for a space) undone.
func mountPoints(info string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.SplitSeq(info, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		out[unescapeMount(f[4])] = true
	}
	return out
}

// unescapeMount undoes mountinfo's octal escapes.
func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
