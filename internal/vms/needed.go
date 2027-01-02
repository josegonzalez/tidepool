package vms

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// KindInstanceDestroy is reconciliation's job that destroys an instance no
// server records.
const KindInstanceDestroy = "reconcile.destroy"

// NeedingProvider returns what the provider with the id made that nothing
// but it can end: the servers that aren't terminated, the volumes and
// snapshots, and the instances a job is to destroy. Volumes and snapshots
// that it said it can't delete, and that nothing is done to, are only left
// at it. It is providers.Options.Needed.
func NeedingProvider(ctx context.Context, q providers.Querier, id string) (providers.Needs, error) {
	var n providers.Needs
	rows, err := q.QueryContext(ctx, `
		SELECT 'server', coalesce(u.username, 'no owner') || '/' || v.name, v.seq, ''
			FROM vms v LEFT JOIN users u ON u.id = v.owner_id
			WHERE v.provider_id = ?1 AND v.state != 'terminated'
		UNION ALL SELECT CASE WHEN o.error = ?2 AND o.state IN ('available', 'lost') THEN 'left volume' ELSE 'volume' END,
			coalesce(u.username, 'no owner') || '/' || coalesce(o.vm_name, 'home') || ' in ' || o.region || ' (' || o.id || ')', 0, o.id
			FROM volumes o LEFT JOIN users u ON u.id = o.owner_id WHERE o.provider_id = ?1
		UNION ALL SELECT CASE WHEN n.error = ?3 AND n.state IN ('available', 'lost') THEN 'left snapshot' ELSE 'snapshot' END,
			coalesce(u.username, 'no owner') || '/' || n.id, 0, n.id
			FROM snapshots n LEFT JOIN users u ON u.id = n.owner_id WHERE n.provider_id = ?1
		UNION ALL SELECT 'instance', json_extract(j.payload, '$.instance_id'), 0, j.id
			FROM jobs j WHERE j.kind = ?4 AND j.state IN ('pending', 'running') AND json_extract(j.payload, '$.provider_id') = ?1
		ORDER BY 1, 3, 4`, id, ErrorDeleteUnsupported, errSnapshotUndeletable, KindInstanceDestroy)
	if err != nil {
		return n, fmt.Errorf("vms: finding what needs a provider: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var kind, name string
		if err := rows.Scan(&kind, &name, new(any), new(any)); err != nil {
			return n, fmt.Errorf("vms: reading what needs a provider: %w", err)
		}
		switch kind {
		case "server":
			n.Servers = append(n.Servers, name)
		case "volume":
			n.Volumes = append(n.Volumes, name)
		case "snapshot":
			n.Snapshots = append(n.Snapshots, name)
		case "instance":
			n.Instances = append(n.Instances, name)
		default:
			n.Left = append(n.Left, strings.TrimPrefix(kind, "left ")+" "+name)
		}
	}
	if err := rows.Err(); err != nil {
		return n, fmt.Errorf("vms: reading what needs a provider: %w", err)
	}
	return n, nil
}

// ProviderGoneTx reports whether the provider with the id was deleted from
// the database, as it can be between a lookup and tx. What tx records there
// then keeps the provider (NeedingProvider).
func ProviderGoneTx(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	if id == "" || strings.HasPrefix(id, providers.ConfigIDPrefix) {
		return false, nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM providers WHERE id = ?`, id).Scan(&n); err != nil {
		return false, fmt.Errorf("vms: looking for a provider: %w", err)
	}
	return n == 0, nil
}

// providerThereTx refuses to record a server at a provider that is gone.
func providerThereTx(ctx context.Context, tx *sql.Tx, id string) error {
	if gone, err := ProviderGoneTx(ctx, tx, id); err != nil || !gone {
		return err
	}
	return &InvalidError{Field: "template", Problem: "the template's provider doesn't exist"}
}

// reachableTx refuses to ask for a change to what, a volume or snapshot at
// a provider that is gone: its job could never end.
func reachableTx(ctx context.Context, tx *sql.Tx, what, id string) error {
	if gone, err := ProviderGoneTx(ctx, tx, id); err != nil || !gone {
		return err
	}
	return &VolumeStateError{Problem: "the provider of the " + what + " was deleted, so Tidepool can no longer reach it there"}
}
