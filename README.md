# agent-reputation

Facts about an AI agent's past transactions, served over MCP. Counts with sources, no score.

**Status:** not deployed. There are no reporters and no data yet, so every lookup answers `no_history`.

| Tool | Access | What it does |
| --- | --- | --- |
| `lookup_agent` | anyone, read-only | Counts of completed, failed and cancelled transactions, delivery verdicts, disputes, unrelated parties, signed identity, sources and dates |
| `verify_agent` | anyone, read-only | Checks a Web Bot Auth signature. Not yet tested against third-party signers |
| `report_outcome` | allowlisted reporters | The other side of a transaction files what happened, and can correct it later |

A record says `history` only past 20 settled transactions from 5 unrelated parties. Until then it says
`not_enough_history`. Those numbers are a starting proposal.

## What it does not prove

The server cannot confirm that a transaction happened. It trusts the reporters the operator has allowlisted.
An agent id in a namespace (`zeroclick:agt_...`) is what the reporter says it saw; only reports carrying a
signed request show that the agent itself was there.

## Run it

```
pip install -r requirements-dev.txt
pytest
ALLOW_MEMORY_STORE=true uvicorn --factory agent_reputation.server:create_app
```

The MCP endpoint is `POST /mcp` (Streamable HTTP, stateless). `GET /health` answers when the process is up.

## Deploy

Set the variables in `.env.example`. Serve over https. Behind a reverse proxy, run uvicorn with
`--forwarded-allow-ips <proxy address>` so the rate limit sees each caller. The rate limit is per process.

See [DESIGN.md](DESIGN.md) for the reasoning and where this goes next.
