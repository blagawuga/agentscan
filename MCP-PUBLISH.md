# Publishing to the official MCP Registry — agentscan

Registry: `https://registry.modelcontextprotocol.io`
Server name: **`dev.wuga/agentscan`** — the namespace is the domain you bought.
Manifest: `~/dev/studio/products/agentscan/server.json` (validated against the
live `2025-12-11/server.schema.json`).

---

## What the registry requires

Validated against the actual schema, not guessed:

- `name` must be `<reverse-domain>/<server>` — `dev.wuga/agentscan` ✅
- required fields: `name`, `description`, `version` — all present
- each `packages[]` entry needs `registryType`, `identifier`, `transport`
- `repository.source` must be `github` with a `url`

Two submission paths, both need the same thing: **proof you own the namespace**,
which is `wuga.dev`. That's why this was blocked until today.

---

## Path A — `mcp-publisher` CLI (recommended)

```bash
# install
curl -L https://github.com/modelcontextprotocol/registry/releases/latest/download/mcp-publisher_linux_amd64.tar.gz \
  | tar xz mcp-publisher

# 1. authenticate as the domain owner
./mcp-publisher login github
#    -> opens brandonlowesingh.club... no: opens GitHub device flow in your browser

# 2. publish
cd ~/dev/studio/products/agentscan
./mcp-publisher publish
```

`login github` proves your GitHub identity. The namespace `dev.wuga` additionally
requires DNS proof — the publisher asks you to add a TXT record:

```
TXT  dev.wuga   <token the CLI prints>
```

Add it in Cloudflare → DNS, wait for propagation, re-run. That's the whole gate.

---

## Path B — GitHub Actions (better long term)

The registry supports publishing from CI via OIDC, so a release auto-publishes:

```yaml
# .github/workflows/mcp-publish.yml
name: publish to MCP registry
on:
  release:
    types: [published]
permissions:
  id-token: write
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: install publisher
        run: |
          curl -L https://github.com/modelcontextprotocol/registry/releases/latest/download/mcp-publisher_linux_amd64.tar.gz \
            | tar xz mcp-publisher
      - name: publish
        run: |
          ./mcp-publisher login dns --domain wuga.dev --private-key "${{ secrets.MCP_DNS_KEY }}"
          ./mcp-publisher publish
```

---

## Verify after publishing

```bash
# should return the server
curl "https://registry.modelcontextprotocol.io/v0/servers?search=agentscan"

# should return the detail doc
curl "https://registry.modelcontextprotocol.io/v0/servers/dev.wuga/agentscan/versions/0.1.0"
```

---

## The other four registries

Once the official registry lists it, the rest are much easier — most scrape it.

| Registry | Submission |
|---|---|
| **Glama** (`glama.ai/mcp`) | claim the server by GitHub repo; auto-inspects |
| **mcp.so** | submit form, URL + description |
| **Smithery** (`smithery.ai`) | connects to your server and inspects it |
| **awesome-mcp-servers** (99k ★) | one PR adding a row, with the Glama badge |

`punkpeye/awesome-mcp-servers` has ~6,800 open PRs — expect a wait. Submit anyway;
it's permanent placement on the biggest list in the category.

---

## Blockers

- **`mcp-publisher login`** needs your GitHub auth — a browser device flow I can't complete.
- **TXT record** must be added by you in Cloudflare (I can't reach the API without a token).
- **npm package** — if we want an `npx agentscan-mcp` install path, that needs an npm
  account and `NPM_TOKEN`. The Go path above works without it.

Everything up to the login is done: manifest written, schema-validated, module
path confirmed resolvable on the public proxy.
