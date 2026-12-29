# awindex

The AitherNet Index from the shell and MCP: a hand-curated, git-backed map of the internet where every entry records **who** checked it and **how**.

It reads a local checkout of [Aitherium/aithernet-index](https://github.com/Aitherium/aithernet-index) when present, and falls back to https://index.aitherium.com otherwise. Stdlib only, Python 3.10+.

## Install

```bash
# Core CLI (stdlib only)
pip install awindex

# With stdio MCP server support for AI agents
pip install 'awindex[mcp]'
```

## Quickstart

```bash
# Resolve a .aither keyword -> route + computed trust tier (exits 1 if not indexed)
awindex resolve neocities

# Full-text search across indexed entries
awindex search "digital garden"

# Inspect full provenance and verification evidence for a record
awindex show neocities.org

# Validate a local checkout of the aithernet-index repository
awindex --root records check

# Serve the index to MCP-compatible coding agents over stdio
awindex mcp
```

## Evidence-Based Trust Tiers

Trust is always **computed from evidence**, never self-declared:

| Tier | Evidence Required |
|---|---|
| `submitted` | Entry submitted to the git index |
| `reachable` | Verification bot fetched the target live |
| `owner-proven` | Site serves `/.well-known/aithernet.json` |
| `vouched` | Independently vouched by two people other than the submitter |

## Links

- Index: https://index.aitherium.com
- Source: https://github.com/Aitherium/aithernet-index

License: MIT (code) · CC BY 4.0 (index data)
