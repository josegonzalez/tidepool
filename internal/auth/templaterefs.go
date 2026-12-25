package auth

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Template references (PRD §7.26.4). A permission set stored in the
// database names its templates by id, so renaming a template doesn't
// change who may use it; the API takes names (or ids) and resolves them
// when the set is written. A set the configuration file declares names
// templates by name, as people write them, and its names are resolved
// whenever permissions are worked out, so the file stays the source of
// truth across template creates, renames and deletes. A declared name no
// template has matches nothing; CheckTemplateRefs lists those.

// TemplateRef is a template's id and name.
type TemplateRef struct {
	// ID is empty for a name a declared set gives that no template has.
	ID string
	// Name is empty for an id whose template was deleted.
	Name string
	// Hidden marks a database template a declared one of the same name
	// hides; its name resolves to the declared template.
	Hidden bool
}

// templateIndex finds templates by id and by name, and in prof, host
// profiles.
type templateIndex struct {
	byID   map[string]string
	byName map[string]string
	// prof is nil in an index of nothing; read it with profiles.
	prof *templateIndex
}

// profiles is the host profiles' index, empty when idx has none.
func (idx templateIndex) profiles() templateIndex {
	if idx.prof == nil {
		return templateIndex{}
	}
	return *idx.prof
}

func (s *Service) templateIndex(ctx context.Context) (templateIndex, error) {
	refs, err := s.templates(ctx)
	if err != nil {
		return templateIndex{}, err
	}
	profiles, err := s.profiles(ctx)
	if err != nil {
		return templateIndex{}, err
	}
	idx, prof := newIndex(refs), newIndex(profiles)
	idx.prof = &prof
	return idx, nil
}

func newIndex(refs []TemplateRef) templateIndex {
	idx := templateIndex{byID: map[string]string{}, byName: map[string]string{}}
	for _, r := range refs {
		idx.byID[r.ID] = r.Name
		if !r.Hidden {
			idx.byName[strings.ToLower(r.Name)] = r.ID
		}
	}
	return idx
}

// id returns the id of the template ref names, by id or by name.
func (idx templateIndex) id(ref string) (string, bool) {
	if _, ok := idx.byID[ref]; ok {
		return ref, true
	}
	id, ok := idx.byName[strings.ToLower(ref)]
	return id, ok
}

// resolveForWrite turns the template names and ids of a document being
// written to the database into ids, refusing one no template has. Call it
// inside the transaction that writes the set: no other write commits
// while that one is open, so nothing named is deleted before the set
// names it.
func (s *Service) resolveForWrite(ctx context.Context, p *permissions.Permissions) error {
	if p == nil || (len(p.Templates) == 0 && len(p.EnrollHosts) == 0) {
		return nil
	}
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return err
	}
	cp := *p
	if cp.EnrollHosts, err = resolveProfiles(idx.profiles(), p.EnrollHosts); err != nil {
		return err
	}
	*p = cp
	if len(p.Templates) == 0 {
		return nil
	}
	out := make([]string, len(p.Templates))
	for i, ref := range p.Templates {
		if ref == permissions.Any {
			out[i] = ref
			continue
		}
		id, ok := idx.id(ref)
		if !ok {
			return &InputError{Field: fmt.Sprintf("permissions.templates[%d]", i), Msg: fmt.Sprintf("names no template: %q", ref)}
		}
		out[i] = id
	}
	cp = *p
	cp.Templates = out
	*p = cp
	return nil
}

// resolveDeclared returns a declared set's document with its template
// names turned into ids, leaving out names no template has.
func resolveDeclared(idx templateIndex, p permissions.Permissions) permissions.Permissions {
	p.EnrollHosts = declaredProfiles(idx.profiles(), p.EnrollHosts)
	if len(p.Templates) == 0 {
		return p
	}
	var ids []string
	for _, ref := range p.Templates {
		if ref == permissions.Any {
			ids = append(ids, ref)
		} else if id, ok := idx.id(ref); ok {
			ids = append(ids, id)
		}
	}
	p.Templates = ids
	return p
}

// refs describes a set's templates: for a database set, each id with its
// template's current name; for a declared set, each name with the id it
// resolves to.
func refs(idx templateIndex, ps PermissionSet) []TemplateRef {
	var out []TemplateRef
	for _, ref := range ps.Permissions.Templates {
		switch {
		case ref == permissions.Any:
			out = append(out, TemplateRef{ID: ref, Name: ref})
		case ps.Source == SourceConfig:
			id, _ := idx.id(ref)
			out = append(out, TemplateRef{ID: id, Name: ref})
		default:
			out = append(out, TemplateRef{ID: ref, Name: idx.byID[ref]})
		}
	}
	return out
}

// effectiveRefs describes the templates of an effective document, which
// holds ids.
func effectiveRefs(idx templateIndex, p permissions.Permissions) []TemplateRef {
	return refs(idx, PermissionSet{Source: SourceDatabase, Permissions: p})
}

// declaredMatches remembers which template or host profile each name a
// declared set gives resolved to when last checked, keyed by kind, set
// and name.
type declaredMatches struct {
	mu     sync.Mutex
	seeded bool
	ids    map[string]string
}

// declaredRef is a name a declared set gives.
type declaredRef struct{ set, name string }

// declaredRefs are the names of one kind of object the declared sets
// give, and how a match is reported.
type declaredRefs struct {
	// noun is the kind in messages, and key what the audit entry's
	// action and details call it.
	noun, key string
	idx       templateIndex
	refs      []declaredRef
}

func (s *Service) declaredRefs(idx templateIndex) []declaredRefs {
	tpl := declaredRefs{noun: "template", key: "template", idx: idx}
	prof := declaredRefs{noun: "host profile", key: "host_profile", idx: idx.profiles()}
	for _, c := range s.cfg().PermissionSets {
		for _, ref := range c.Permissions.Templates {
			if ref != permissions.Any {
				tpl.refs = append(tpl.refs, declaredRef{c.Name, ref})
			}
		}
		seen := map[string]bool{permissions.Any: true}
		for _, e := range c.Permissions.EnrollHosts {
			for _, ref := range e.Profiles {
				if k := strings.ToLower(ref); !seen[k] {
					seen[k] = true
					prof.refs = append(prof.refs, declaredRef{c.Name, ref})
				}
			}
		}
	}
	return []declaredRefs{tpl, prof}
}

// CheckTemplateRefs checks the template and host profile names the
// declared permission sets give, after the templates, the profiles or
// the configuration change. It returns a warning for each name no
// template or profile has, which matches nothing. A name that starts
// matching one, or matches another one than before (one created or
// renamed to it, or a declared template gone so the database template it
// hid takes the name), now grants that one: it is logged and recorded in
// the audit log as permission_set.template_match or
// permission_set.host_profile_match by system. The first check, at
// startup, only notes what matches.
func (s *Service) CheckTemplateRefs(ctx context.Context) ([]string, error) {
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return nil, err
	}
	m := &s.matches
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	cur := map[string]string{}
	for _, d := range s.declaredRefs(idx) {
		for _, ref := range d.refs {
			id, ok := d.idx.id(ref.name)
			if !ok {
				out = append(out, fmt.Sprintf("permission set %q names %s %q, which doesn't exist; it matches nothing", ref.set, d.noun, ref.name))
				continue
			}
			key := d.key + "\x00" + strings.ToLower(ref.set) + "\x00" + strings.ToLower(ref.name)
			cur[key] = id
			if !m.seeded || m.ids[key] == id {
				continue
			}
			s.logger.Info("auth: a declared permission set's "+d.noun+" name now matches a "+d.noun,
				slog.String("permission_set", ref.set), slog.String(d.key, ref.name), slog.String(d.key+"_id", id))
			// Record queues the entry and retries its write.
			_ = s.rec.Record(ctx, audit.Entry{Actor: &audit.System, Action: "permission_set." + d.key + "_match",
				Target:  audit.Target{Type: "permission_set", ID: configSetID(ref.set), Name: ref.set},
				Details: map[string]any{d.key: ref.name, d.key + "_id": id, "previous_" + d.key + "_id": m.ids[key]}})
		}
	}
	m.ids, m.seeded = cur, true
	return out, nil
}

// LogTemplateWarnings runs CheckTemplateRefs, for after the templates or
// the host profiles change, logs its warnings and returns them.
func (s *Service) LogTemplateWarnings(ctx context.Context) []string {
	warnings, err := s.CheckTemplateRefs(ctx)
	if err != nil {
		s.logger.Error("auth: checking the declared permission sets' templates and host profiles", slog.String("error", err.Error()))
		return nil
	}
	for _, w := range warnings {
		s.logger.Warn("auth: " + w)
	}
	return warnings
}
