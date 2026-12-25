package vms

import (
	"context"
	"errors"

	"github.com/josegonzalez/tidepool/internal/templates"
)

// SharingAllowed reports whether the server may be shared (§7.17.1):
// its template's current version doesn't turn sharing off. Like sudo
// (§7.9.2) it is read from the current version, not the one the server
// was made with, so turning it off reaches the servers there already
// are. A server whose template is gone can't be shared.
func (s *Service) SharingAllowed(ctx context.Context, v VM) (bool, error) {
	tpl, err := s.tpls.Get(ctx, v.TemplateID)
	if errors.Is(err, templates.ErrNotFound) {
		return false, nil
	}
	return err == nil && tpl.Settings.Sharing, err
}

// SharingAllowedIDs reports, for auth.Service.SetSharingFilter, which of
// the servers with the ids may be shared now. A server that doesn't
// exist may not.
func (s *Service) SharingAllowedIDs(ctx context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := s.List(ctx, Filter{IDs: ids, Pool: PoolInclude})
	if err != nil {
		return nil, err
	}
	byTemplate := map[string]bool{}
	for _, v := range list {
		ok, seen := byTemplate[v.TemplateID]
		if !seen {
			if ok, err = s.SharingAllowed(ctx, v); err != nil {
				return nil, err
			}
			byTemplate[v.TemplateID] = ok
		}
		out[v.ID] = ok
	}
	return out, nil
}
