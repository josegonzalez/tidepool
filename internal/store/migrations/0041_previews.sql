-- HTTP previews (PRD §7.18), used by internal/previews: a URL on the
-- preview domain that forwards to a port on a server. subdomain is the
-- label before the preview domain, unique in the installation: the
-- default <port>-<vm>-<user>, or the owner's own when custom is set.
-- access is the owner's choice, which a template can override (§7.18.2).
-- protocol is http; raw TCP is forwarded through the CLI (§7.18.3). A
-- terminated server's rows are deleted when a preview is next added or
-- changed.
CREATE TABLE previews (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'http',
  subdomain TEXT NOT NULL UNIQUE,
  custom INTEGER NOT NULL DEFAULT 0,
  access TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  UNIQUE (vm_id, port)
);
