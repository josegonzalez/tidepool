package vms

import (
	"context"

	"github.com/josegonzalez/tidepool/internal/config"
)

// PlanVolume is a volume the agent's mounts step sets up (§7.4.1): the
// provider mounted it at MountPath, and the agent gives its root to the
// owner.
type PlanVolume struct {
	Kind      string
	MountPath string
}

// planVolumes are the mounts of the server's plan: its volumes the
// provider made, and a fresh home; homes at /home/<login> and data
// volumes at the template's mount path.
func (s *Service) planVolumes(ctx context.Context, id, login string, set config.TemplateSettings) ([]PlanVolume, error) {
	var out []PlanVolume
	add := func(kind string) {
		path := set.Data.MountPath
		if kind == VolumeHome {
			path = "/home/" + login
		}
		out = append(out, PlanVolume{Kind: kind, MountPath: path})
	}
	vols, err := s.VMVolumes(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, vol := range vols {
		if vol.ProviderVolumeID != "" && vol.State != VolumeAttaching {
			add(vol.Kind)
		}
	}
	home, err := s.HomeOf(ctx, id)
	if err != nil {
		return nil, err
	}
	if home.Mode == HomeFresh {
		add(VolumeHome)
	}
	return out, nil
}
