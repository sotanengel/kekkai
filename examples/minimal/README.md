# Minimal

Smallest declaration that still passes `kekkai plan`.

## Allows

- A local model with no credential
- The default workspace mount
- Cost and time limits

## Does not allow

- Any egress host
- Any tool
- Any credential
- A boundary check (`boundary.ref` is absent, so plan warns `HARNESS-W008`)

Copy this directory and open holes one at a time. Do not start from a
wide declaration and try to close it later.
