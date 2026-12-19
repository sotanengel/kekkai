# Internal API

One custom reverse-proxy preset. The credential value is read from
`INVENTORY_API_TOKEN` at apply time and never written in this file.

## Allows

- HTTPS to `api.example.com:443`
- The `inventory` HTTP tool
- Credential injection through the `inventory-api` preset

## Does not allow

- Any other host
- Built-in Claude Code or Codex presets
- The credential in the agent environment (`inject: env`)
- Irreversible tools
