# With boundary and approvals

The harness declares what this agent wants. `boundary.yaml` is the
organisation ceiling. Plan fails if the harness asks for more than the
boundary allows.

## Allows

- Document search (read)
- Slack draft send, only after `team:platform` approval
- Egress to `api.anthropic.com:443` and `slack.com:443`
- Boundary subset check (`boundary検査: 合格`)

## Does not allow

- Irreversible tools without approval
- Approval bypass (`approval-bypass:*` is denied)
- Hosts, mounts, or credential scopes outside the boundary allow list
- Cost or time limits above the boundary maxima
