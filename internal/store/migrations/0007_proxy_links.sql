-- Built-in accounts linked to an auth proxy identity (PRD §7.26.1-3),
-- used by internal/auth.

-- proxy_name is the proxy user name a built-in account is linked to:
-- proxy sign-in with that name signs into the account. Null when the
-- account isn't linked; proxy-created accounts keep it null, their
-- username being their proxy name. proxy_linked_by is the admin whose
-- link invite made the link.
ALTER TABLE users ADD COLUMN proxy_name TEXT COLLATE NOCASE;
ALTER TABLE users ADD COLUMN proxy_linked_at TIMESTAMP;
ALTER TABLE users ADD COLUMN proxy_linked_by TEXT REFERENCES users(id);
CREATE UNIQUE INDEX users_proxy_name ON users (proxy_name);

-- The last link removed (unlinked, or by bootstrap recovery): its proxy
-- name, when it was made and when it was removed, so admins can review
-- what was added while it lasted. Cleared when the account is linked
-- again.
ALTER TABLE users ADD COLUMN unlinked_proxy_name TEXT;
ALTER TABLE users ADD COLUMN unlinked_proxy_linked_at TIMESTAMP;
ALTER TABLE users ADD COLUMN proxy_unlinked_at TIMESTAMP;

-- A link invite names the built-in account it links (user_id) and the
-- proxy user name that may accept it (proxy_name), and has no role (an
-- empty role); a role invite has neither.
ALTER TABLE invites ADD COLUMN user_id TEXT REFERENCES users(id);
ALTER TABLE invites ADD COLUMN proxy_name TEXT COLLATE NOCASE;

-- How an invite was made: from a password session, or signed in through
-- the auth proxy. Unlinking an account revokes the pending invites it
-- made through the proxy.
ALTER TABLE invites ADD COLUMN created_via TEXT NOT NULL DEFAULT 'session' CHECK (created_via IN ('session', 'proxy'));

-- How a token was made: from a password session, or signed in through
-- the auth proxy. Tokens made through the proxy follow
-- auth.proxy.token_sign_in_window and are revoked when the account is
-- unlinked.
ALTER TABLE api_tokens ADD COLUMN created_via TEXT NOT NULL DEFAULT 'session' CHECK (created_via IN ('session', 'proxy'));
