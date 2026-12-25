# Registered hosts

## Labels

Permission sets match registered hosts by their labels. A label comes from one of four places, its source, which `tidepool hosts list` and `tidepool hosts show` print after it:

- `enrollment` - the host's registration or its join token.
- `ui` - an edit with `tidepool hosts labels` or the API.
- `agent` - the host's agent, which reports `os`, `arch` and `hostname`.
- `discovery` - the tags of a cloud instance.

> **Warning:** `os`, `arch` and `hostname` come from the machine itself. A compromised or malicious host can report anything, so don't grant access on these three alone. Name a label that you set as well:

```yaml
host_logins:
  - labels: { env: staging, os: linux }
    logins: [deploy]
```
