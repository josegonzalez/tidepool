package auth

import (
	"fmt"
	"slices"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// Host profile references (PRD §7.26.4). enroll_hosts entries name host
// profiles as templates are named: a set stored in the database by id,
// so renaming a profile doesn't change whom an entry covers, and a set
// the configuration file declares by name, resolved whenever permissions
// are worked out, so a declared entry covers whichever profile has the name
// now. A declared name no profile has matches nothing; CheckTemplateRefs
// lists those.

// resolveProfiles returns the entries with their profile names and ids
// turned into ids, refusing a name no profile has.
func resolveProfiles(idx templateIndex, entries []permissions.EnrollHosts) ([]permissions.EnrollHosts, error) {
	if entries == nil {
		return nil, nil
	}
	out := make([]permissions.EnrollHosts, len(entries))
	for i, e := range entries {
		out[i] = permissions.EnrollHosts{Labels: e.Labels, Profiles: make([]string, len(e.Profiles))}
		for j, ref := range e.Profiles {
			if ref == permissions.Any {
				out[i].Profiles[j] = ref
				continue
			}
			id, ok := idx.id(ref)
			if !ok {
				return nil, &InputError{Field: fmt.Sprintf("permissions.enroll_hosts[%d].profiles[%d]", i, j),
					Msg: fmt.Sprintf("names no host profile: %q", ref)}
			}
			out[i].Profiles[j] = id
		}
	}
	return out, nil
}

// declaredProfiles returns a declared set's entries with their profile
// names turned into ids, leaving out names no profile has.
func declaredProfiles(idx templateIndex, entries []permissions.EnrollHosts) []permissions.EnrollHosts {
	if entries == nil {
		return nil
	}
	out := make([]permissions.EnrollHosts, len(entries))
	for i, e := range entries {
		out[i] = permissions.EnrollHosts{Labels: e.Labels, Profiles: []string{}}
		for _, ref := range e.Profiles {
			if ref == permissions.Any {
				out[i].Profiles = append(out[i].Profiles, ref)
			} else if id, ok := idx.id(ref); ok {
				out[i].Profiles = append(out[i].Profiles, id)
			}
		}
	}
	return out
}

// profileRefs describes the host profiles a set's enroll_hosts entries
// name, once each in the order first named: for a database set, each id
// with its profile's current name; for a declared set, each name with
// the id it resolves to.
func profileRefs(idx templateIndex, ps PermissionSet) []TemplateRef {
	var out []TemplateRef
	var seen []string
	for _, e := range ps.Permissions.EnrollHosts {
		for _, ref := range e.Profiles {
			if slices.Contains(seen, ref) {
				continue
			}
			seen = append(seen, ref)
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
	}
	return out
}
