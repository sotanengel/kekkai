# Coding agent

Claude Code preset. The API key stays in the inject proxy. The same
shape works for Codex: use `provider: openai`, `preset: codex`, and
`api.openai.com:443`.

## Allows

- HTTPS CONNECT to `api.anthropic.com:443` only
- The model credential injected by the egress proxy (`preset: claude-code`)
- A writable workspace

## Does not allow

- Any other egress host
- Extra tools or credentials
- The raw API key in the agent environment
- Irreversible tools (none are declared)
