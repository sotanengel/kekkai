# Scheduled job

Unattended run. No human is present to approve an irreversible action,
so the declaration never opens one.

## Allows

- HTTPS to `metrics.example.com:443`
- The read-only `report-fetch` tool
- A 10 minute task timeout that matches `limits.time.per_task`
- A read-only workspace

## Does not allow

- Credentials
- Irreversible tools
- A writable workspace
- Any host other than the metrics API
