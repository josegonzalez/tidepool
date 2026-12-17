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

// templateIndex finds templates by id and by name.
type templateIndex struct {
	byID   map[string]string
	byName map[string]string
}

func (s *Service) templateIndex(ctx context.Context) (templateIndex, error) {
	refs, err := s.templates(ctx)
	if err != nil {
		return templateIndex{}, err
	}
	idx := templateIndex{byID: map[string]string{}, byName: map[string]string{}}
	for _, r := range refs {
		idx.byID[r.ID] = r.Name
		if !r.Hidden {
			idx.byName[strings.ToLower(r.Name)] = r.ID
		}
	}
	return idx, nil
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
// written to the database into ids, refusing one no template has.
func (s *Service) resolveForWrite(ctx context.Context, p *permissions.Permissions) error {
	if p == nil || len(p.Templates) == 0 {
		return nil
	}
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return err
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
	cp := *p
	cp.Templates = out
	*p = cp
	return nil
}

// resolveDeclared returns a declared set's document with its template
// names turned into ids, leaving out names no template has.
func resolveDeclared(idx templateIndex, p permissions.Permissions) permissions.Permissions {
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

// declaredMatches remembers which template each name a declared set
// gives resolved to when last checked, keyed by set and name.
type declaredMatches struct {
	mu     sync.Mutex
	seeded bool
	ids    map[string]string
}

// CheckTemplateRefs checks the template names the declared permission
// sets give, after the templates or the configuration change. It returns
// a warning for each name no template has, which matches nothing. A name
// that starts matching a template, or matches another one than before
// (a template created or renamed to it, or a declared template gone so
// the database template it hid takes the name), now grants that template:
// it is logged and recorded in the audit log as
// permission_set.template_match by system. The first check, at startup,
// only notes what matches.
func (s *Service) CheckTemplateRefs(ctx context.Context) ([]string, error) {
	idx, err := s.templateIndex(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	type match struct{ set, name, id string }
	var matched []match
	for _, c := range s.cfg().PermissionSets {
		for _, ref := range c.Permissions.Templates {
			if ref == permissions.Any {
				continue
			}
			id, ok := idx.id(ref)
			if !ok {
				out = append(out, fmt.Sprintf("permission set %q names template %q, which doesn't exist; it matches nothing", c.Name, ref))
				continue
			}
			matched = append(matched, match{c.Name, ref, id})
		}
	}
	m := &s.matches
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := make(map[string]string, len(matched))
	for _, mt := range matched {
		key := strings.ToLower(mt.set) + "\x00" + strings.ToLower(mt.name)
		cur[key] = mt.id
		if !m.seeded || m.ids[key] == mt.id {
			continue
		}
		s.logger.Info("auth: a declared permission set's template name now matches a template",
			slog.String("permission_set", mt.set), slog.String("template", mt.name), slog.String("template_id", mt.id))
		// Record queues the entry and retries its write.
		_ = s.rec.Record(ctx, audit.Entry{Actor: &audit.System, Action: "permission_set.template_match",
			Target:  audit.Target{Type: "permission_set", ID: configSetID(mt.set), Name: mt.set},
			Details: map[string]any{"template": mt.name, "template_id": mt.id, "previous_template_id": m.ids[key]}})
	}
	m.ids, m.seeded = cur, true
	return out, nil
}

// LogTemplateWarnings runs CheckTemplateRefs, for after the templates
// change, logs its warnings and returns them.
func (s *Service) LogTemplateWarnings(ctx context.Context) []string {
	warnings, err := s.CheckTemplateRefs(ctx)
	if err != nil {
		s.logger.Error("auth: checking the declared permission sets' templates", slog.String("error", err.Error()))
		return nil
	}
	for _, w := range warnings {
		s.logger.Warn("auth: " + w)
	}
	return warnings
}
