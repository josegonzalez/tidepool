package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
)

// devcontainer runs the owner's devcontainer step and keeps its record
// in devcontainer.Dir, root's, for the login shell and the recorder to
// enter (§7.20.3): written when the repository has a devcontainer, even
// one that couldn't start, so sessions say why they stay on the server,
// and removed when it has none. The step fails only when the record
// can't be kept, or as the owner's step fails.
func (s steps) devcontainer(ctx context.Context, a gen.AgentAccount, plan *gen.AgentRepoPlan) (string, error) {
	defer s.buildDevcontainer()()
	if err := rootFolder(ctx, s.sys, s.rootUID, devcontainer.DockerConfigDir); err != nil {
		return "", err
	}
	text, rec, err := s.owner.devcontainer(ctx, a, plan)
	if err != nil {
		return text, err
	}
	if err := s.keepDevcontainer(ctx, a, rec); err != nil {
		return text, err
	}
	return text, nil
}

// keepDevcontainer writes the account's record, or removes it when rec
// is nil. The remote environment may hold secrets, so the record is
// written as the secret variables are: a new file, root's, readable by
// nobody until it is the account's group's (0440), then takes the old
// one's place, so a session that starts meanwhile, or after a failure,
// reads the old record whole. Each write sets the group and the mode
// again.
func (s steps) keepDevcontainer(ctx context.Context, a gen.AgentAccount, rec *devcontainer.Record) error {
	defer s.lockRecords()()
	return s.writeDevcontainer(ctx, a, rec)
}

// lockRecords holds the devcontainer records for a read and a write of
// them, by a step or the watcher, and returns what lets go of them. It
// is never held while Docker is asked something.
func (s steps) lockRecords() func() {
	if s.records == nil {
		return func() {}
	}
	s.records.mu.Lock()
	return s.records.mu.Unlock
}

// devcontainerRecords guards the devcontainer records.
type devcontainerRecords struct {
	mu sync.Mutex
	// building is set while the step builds and starts a container,
	// which runs before its setup commands have: the watcher leaves it
	// to the step until then.
	building bool
}

// buildDevcontainer notes that the step is under way, until what it
// returns is called.
func (s steps) buildDevcontainer() func() {
	set := func(on bool) {
		defer s.lockRecords()()
		if s.records != nil {
			s.records.building = on
		}
	}
	set(true)
	return func() { set(false) }
}

// writeDevcontainer is keepDevcontainer with the records held.
func (s steps) writeDevcontainer(ctx context.Context, a gen.AgentAccount, rec *devcontainer.Record) error {
	file := devcontainer.File(devcontainer.Dir, a.Uid)
	if rec == nil {
		if err := s.sys.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := devcontainer.Marshal(*rec)
	if err != nil {
		return err
	}
	if err := rootFolder(ctx, s.sys, s.rootUID, devcontainer.Dir); err != nil {
		return err
	}
	chown, err := s.sys.LookPath("chown")
	if err != nil {
		return fmt.Errorf("chown isn't installed: %w", err)
	}
	tmp := file + ".new"
	defer func() { _ = s.sys.Remove(tmp) }()
	if err := s.sys.WriteFile(tmp, data, 0o400); err != nil {
		return err
	}
	out := newTail(maxStepOutput)
	if err := s.sys.Run(ctx, out, chown, "0:"+strconv.Itoa(a.Gid), tmp); err != nil {
		return &outputError{err: fmt.Errorf("chown failed: %w", err), output: out.String()}
	}
	if err := s.sys.Chmod(tmp, 0o440); err != nil {
		return err
	}
	return s.sys.Rename(tmp, file)
}

// clearDevcontainers removes every account's record: a run without a
// devcontainer step is of a server with none.
func (s steps) clearDevcontainers() {
	defer s.lockRecords()()
	entries, err := s.sys.ReadDir(devcontainer.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = s.sys.Remove(devcontainer.Dir + "/" + e.Name())
	}
}

// findDocker is where the docker CLI is on sys, in the places the login
// shell looks (devcontainer.DockerPaths), "" when it is in none.
func findDocker(sys System) string {
	for _, p := range devcontainer.DockerPaths {
		if info, err := sys.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// devcontainerEvery is how often the agent checks the owner's
// devcontainer is still the one its record names.
const devcontainerEvery = 30 * time.Second

// dockerAskTimeout bounds each question to Docker about the container.
const dockerAskTimeout = 10 * time.Second

// followTimeout bounds reading a found container's configuration, and
// followRetry is how long the agent waits before it reads that of one
// sessions couldn't use again.
const (
	followTimeout = time.Minute
	followRetry   = 5 * time.Minute
)

// watchDevcontainer follows the owner's devcontainer until ctx ends: a
// container rebuilt or started again under another id, as `devcontainer
// up` does after a change, is found by the label the devcontainer CLI
// gives it (devcontainer.local_folder) and the record names it, so new
// sessions enter it. Only the agent, root, looks it up; the login shell
// trusts nothing but the record.
func (a *Agent) watchDevcontainer(ctx context.Context) {
	t := a.clock.NewTicker(devcontainerEvery)
	defer t.Stop()
	var last followed
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
		if acct := a.account.Load(); acct != nil {
			if err := a.boot.steps.followDevcontainer(ctx, *acct, &last, a.clock.Now()); err != nil {
				a.log.Warn("agent: following the devcontainer failed", slog.String("error", err.Error()))
			}
		}
	}
}

// followed is the last container followDevcontainer found that sessions
// can't use, and when it is looked at again.
type followed struct {
	id    string
	again time.Time
}

// folderFromImage reports whether the container's image already names
// the folder as its devcontainer.local_folder, which docker ps's filter
// matches too. The devcontainer CLI labels the containers it makes, not
// its images, which carry devcontainer.metadata alone, so such a
// container may be any the owner ran from an image that claims the
// folder, and isn't one to give their sessions and secrets to.
func folderFromImage(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), docker, id, folder string) (bool, error) {
	image, err := run(ctx, docker, append(devcontainer.DockerArgs(""), "inspect", "--type", "container", "--format", "{{.Image}}", id)...)
	if err != nil {
		return false, fmt.Errorf("the image of container %s can't be read: %w", id, err)
	}
	out, err := run(ctx, docker, append(devcontainer.DockerArgs(""), "inspect", "--type", "image", "--format", "{{json .Config.Labels}}",
		strings.TrimSpace(string(image)))...)
	labels := map[string]string{}
	if err == nil {
		err = json.Unmarshal(out, &labels)
	}
	if err != nil {
		return false, fmt.Errorf("the labels of the image of container %s can't be read: %w", id, err)
	}
	return labels["devcontainer.local_folder"] == folder, nil
}

// followDevcontainer records the owner's running devcontainer when the
// container the record names is gone, or the record says why there is
// none: one the owner started since, with its remote user, workspace and
// remoteEnv as its configuration is now. One that sessions can't use is
// recorded with why, which is the error returned, once. A record that
// was written or removed while Docker was asked is left as it is then,
// and so is one the step is about to write.
func (s steps) followDevcontainer(ctx context.Context, a gen.AgentAccount, last *followed, now time.Time) error {
	file := devcontainer.File(devcontainer.Dir, a.Uid)
	unlock := s.lockRecords()
	b, err := s.sys.ReadFile(file)
	building := s.records != nil && s.records.building
	unlock()
	if err != nil || building {
		return nil
	}
	var rec devcontainer.Record
	if json.Unmarshal(b, &rec) != nil || rec.Validate() != nil || rec.LocalFolder == "" || rec.UID != a.Uid {
		return nil
	}
	docker := findDocker(s.sys)
	if docker == "" {
		return nil
	}
	run := func(ctx context.Context, docker string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, dockerAskTimeout)
		defer cancel()
		out := newTail(maxStepOutput)
		err := s.sys.Run(ctx, out, docker, args...)
		if err != nil && strings.Contains(out.String(), "No such container") {
			return nil, devcontainer.ErrNoContainer
		}
		return []byte(out.String()), err
	}
	if rec.Error == "" {
		if _, err := devcontainer.ContainerState(ctx, run, docker, "", rec.Container); !errors.Is(err, devcontainer.ErrNoContainer) {
			return nil
		}
	}
	out, err := run(ctx, docker, append(devcontainer.DockerArgs(""), "ps", "--quiet", "--no-trunc",
		"--filter", "label=devcontainer.local_folder="+rec.LocalFolder, "--filter", "status=running")...)
	if err != nil {
		return err
	}
	ids := []string{}
	for _, id := range strings.Fields(string(out)) {
		inherited, err := folderFromImage(ctx, run, docker, id, rec.LocalFolder)
		if err != nil {
			return err
		}
		if !inherited {
			ids = append(ids, id)
		}
	}
	if len(ids) != 1 || (last.id == ids[0] && now.Before(last.again)) {
		return nil
	}
	next, err := s.owner.foundDevcontainer(ctx, a, docker, rec.LocalFolder, ids[0])
	if err != nil {
		return err
	}
	// What it failed at may be the agent stopping, or the container.
	if err := ctx.Err(); err != nil {
		return err
	}
	*last = followed{}
	if next.Error != "" {
		if st, err := devcontainer.ContainerState(ctx, run, docker, "", ids[0]); err != nil || !st.Usable(ids[0]) {
			return nil
		}
		*last = followed{id: ids[0], again: now.Add(followRetry)}
	}
	if next.Error != "" && next.Error == rec.Error {
		return nil
	}
	defer s.lockRecords()()
	if current, err := s.sys.ReadFile(file); err != nil || !bytes.Equal(current, b) || (s.records != nil && s.records.building) {
		return nil
	}
	if err := s.writeDevcontainer(ctx, a, next); err != nil {
		return err
	}
	if next.Error != "" {
		return errors.New("sessions stay out of the devcontainer the owner started: " + next.Error)
	}
	return nil
}
