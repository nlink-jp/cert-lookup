# ADR-0002: The tool conventions come from nlink-jp/mcptool

| Field | Value |
|-------|-------|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | cert-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and the servers stop copying them). Issue nlink-jp/cert-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it stayed copied into this repository:
- the shell in `internal/mcp/server.go` (`toolResult`, `textResult`, the dispatch), with `errorResult` and `jsonResult`;
- `decodeArgs` and `jsonNames`;
- the serving hook (`notifyContext`);
- the tests of the three probe clients and of a client over a pipe.

cert-lookup is in family B (lookups with structured errors and a response cap); its reference is shodan-lookup (its ADR-0002).

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, up to v0.1.5). What applies here:

1. **Registering the tools (policy §2.1)**:
   - `lookup_certs` is registered with `mcptool.Add` over a struct of its arguments.
   - `get_usage` and `cache_status` are registered with `AddNoArgs`. Their schemas carry an empty `properties: {}`, kept as they are.
   - The schema and the struct name the same set (registration checks it).
2. **Handlers and errors (policy §2.2)**: the argument errors move from today's three codes, `invalid_input`, `invalid_domain` and `too_many_domains`, to mcptool's two (the operator's decision, 2026-11-28).

| Failure | Today's code | From now on | details |
|---|---|---|---|
| `domains` left out or `null` | `invalid_input` | `missing_argument` (mcptool) | `argument: "domains"` |
| `domains` empty | `invalid_input` | `invalid_arguments` | `argument: "domains"` |
| An unknown name or a wrong type | `invalid_input` | `invalid_arguments` (mcptool) | `argument: <name>` |
| A name that cannot be sent (not ASCII, a URL, an IP, a wildcard, malformed) | `invalid_domain` | `invalid_arguments` | `argument: "domains"` |
| More than 20 names | `too_many_domains` | `invalid_arguments` | `argument: "domains"` |

   - A malformed name and too many names are no longer told apart by code; the message tells them apart, worded as today ("…at most 20 distinct domain names per call", and so on). The recovery is the same for both — fix `domains` — and the manual's table says so.
   - The other codes (`no_api_key`, `history_unavailable`, `quota_exhausted`, `invalid_api_key`, `rate_limited`, `timeout`, `upstream_error`, `internal_error`) and their messages stay; `internal_error` becomes mcptool's.
   - An empty `domains` keeps today's message (`provide 'domains' (1-20 domain names)`). A call without `domains` is refused by mcptool, so its message becomes mcptool's `missing required argument "domains"`.
3. **The response cap (policy §1)**: the 128 KiB cap stays here. It still measures the text escaped a second time inside the JSON-RPC response, but written as mcptool writes it — one line, HTML characters kept (`onLine`). It used to measure with `json.Marshal`, counting `<`, `>` and `&` as 6 bytes each. The measured bytes are returned through `mcptool.Text`.
4. **Serving (policy §2.3)**: `runMCP` builds the server with `mcp.New(opts)` and runs it with `serve.Run`, passing `serve.Options{Stdin: stdin, Stdout: stdout}`. `notifyContext` goes; the signal test uses the `serve.NotifyContext` hook. The logger (Warn and above to `Options.Log`) goes in through `mcptool.Options.Logger`. `Workers` 1 and `QueueDepth` 256 are mcptool's defaults, today's values (ADR-0001's decision 2).
5. **Tests (policy §5)**:
   - The tool tests run on `tooltest`. The tests written as hand-made request lines stay, over a helper (`serveWith`) that turns each line into a call of a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - The test of arguments that are not an object goes (nlink-jp/mcp tests it).
   - Before and after are compared with `mcpsnap` (the before is v0.2.0; run without keys, so nothing goes out).
   - The live e2e (`make e2e`) is not run: it spends Validin's 10 queries a day and checks no MCP code.
6. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (the floor is v0.1.1; ADR-031 §3).
7. **Version**: a minor bump (v0.3.0).

## What a client sees change (from mcptool's detailed design §5.1)

- The value's JSON is one line (`cache_status` loses its indentation; `lookup_certs` was already compact). The values are the same.
- `<`, `>` and `&` arrive unescaped: in the names on a certificate, issuer names and DNs, and the other text the CAs and applicants wrote, they arrive as they are, not as `\u003c`, `\u003e` or `\u0026`; so do error messages that echo the caller's domain text. A little more fits under the cap for it (3 above).
- The argument errors' codes become `invalid_arguments` and `missing_argument` as in the table above, with the name in `details.argument`; an unknown name or a wrong type is worded `unknown argument "…"` / `argument "…" must be …`.
- With several problems in one call, the first one reported may change (unknown → missing → type).
- A result that cannot be encoded is worded mcptool's `the result could not be encoded` instead of `encode result: …` (the code stays `internal_error`).
- The manual's (`usage.md`) recovery table is rewritten with the codes above.

These changes share one commit: each follows from swapping the shell for mcptool, and none can be had without the others.

## Defects found (closed by the migration)

- The cap measured with `json.Marshal`, so it counted more than is sent (HTML characters are kept) and dropped issuances before the cap was really reached (3 above).

## Consequences

- `internal/mcp` keeps only the tools, their schemas, the list of codes and the response cap.
- A defect in a convention is fixed once in mcptool and reaches this server by a floor raise.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Keep `invalid_domain` and `too_many_domains` | Off the organization's rule of one code for argument errors (policy §2.2), and the recovery is the same |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0001, shodan-lookup's ADR-0002
- Issue nlink-jp/cert-lookup#2
