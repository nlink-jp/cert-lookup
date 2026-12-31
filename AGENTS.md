# AGENTS.md — cert-lookup

## Summary

A CLI and local MCP server that answers what the public Certificate
Transparency logs recorded for a domain: when and by which CA each certificate was issued,
which other names were on it, and whether it is still valid or revoked. It layers the
SSLMate CT Search API (currently valid certificates, revocation) and Validin (past
issuances — a sample, never complete) into one merged list with a per-domain summary.

Module path: `github.com/nlink-jp/cert-lookup`. Design authority:
[docs/ja/cert-lookup-rfp.ja.md](docs/ja/cert-lookup-rfp.ja.md) (English beside it);
measurements in [docs/ja/cert-lookup-phase0.ja.md](docs/ja/cert-lookup-phase0.ja.md).

**Status: released (versions in CHANGELOG.md and `git tag`; Homebrew `nlink-jp/tap/cert-lookup`).**

## Build / test

```bash
make build   # → dist/cert-lookup (NEVER `go build` directly)
make test    # go test -race -cover ./... then go vet -tags e2e ./...  (offline)
make lint    # golangci-lint — before every commit
make check   # lint + test + build-all
make vuln    # govulncheck over the build; `make package` runs it first and stops on a finding
make e2e     # live; keys from CERT_LOOKUP_SSLMATE_API_KEY / CERT_LOOKUP_VALIDIN_API_KEY
             # (~6 SSLMate queries and 1 Validin query a run; history skips without its key)
```

Go 1.27.5+. Three dependencies, all the organization's own: the TOML decoder
`github.com/nlink-jp/toml` (ADR-026) and the MCP layers: `github.com/nlink-jp/mcp` for the
protocol (organization ADR-030; ADR-0001) and `github.com/nlink-jp/mcptool` for the tool
conventions (organization ADR-031; ADR-0002). Everything else is the standard library.

## Layout

```
main.go              Entry point; delegates to internal/app
source_test.go       No raw control or bidi character in any source file
internal/config/     Strict TOML + CERT_LOOKUP_* loader (ported from vpn-lookup)
internal/guard/      Clean/Cap (Cc/Cf, length caps), RefuseRedirects, ScrubURL
internal/domain/     The ASCII-only domain gate (punycode for IDN), batch of ≤20, Inside()
internal/upstream/   Shared error type (our own messages only) and a bounded body read
internal/sslmate/    SSLMate CT Search v1 client: one page per call, allowance headers
internal/validin/    Validin certificate-history (lookback=1095) and usage client
internal/issuance/   Pure merge (tbs_sha256 → cert fingerprint → issuer C/O/CN + validity
                     + names) and the per-domain summary; DN parsing
internal/cache/      Per-source JSON-file cache (ported from vpn-lookup), dir 0700
internal/engine/     Page walk with caps and pacing, per-kind allowance stops, the Validin
                     quota check before sending, per-source cache, merge
internal/app/        CLI shell: flags (anywhere), validation, text/JSON, --clear-cache, `mcp`
internal/mcp/        MCP tools on nlink-jp/mcptool (protocol: nlink-jp/mcp, both eras; ADR-0001, ADR-0002): lookup_certs / cache_status / get_usage;
                     the 128 KB ceiling (oldest issuances out first, counted per domain);
                     usage.md pinned to tools, arguments, codes and result values by meta-tests
e2e/                 Live suite (build tag "e2e"): example.com, a public suffix, a bad key, a
                     closed port, one Validin history query, the built binary via CLI and MCP
docs/{en,ja}/        RFP and the Phase 0 record
```

## Copy sources

- config, guard, cache, the MCP protocol loop and strict argument decoding, the Makefile and
  `source_test.go`: vpn-lookup (the newest sibling)
- `scripts/`: copied from vpn-lookup, which holds them byte-identical to
  `nlink-jp/.github/templates/` (check-org check 10)

## Gotchas (measured — see the Phase 0 record)

- **The MCP protocol is nlink-jp/mcp's, the tool conventions nlink-jp/mcptool's**
  (ADR-0001, ADR-0002; organization ADR-030, ADR-031). `internal/mcp` never handles
  `initialize` or decodes arguments itself: `New` registers `toolsList()` with
  `mcptool.Add` / `AddNoArgs` (the argument struct's names must be the schema's —
  registration checks it), and the `mcp` subcommand runs it with `serve.Run`. An
  argument error is `invalid_arguments` (or `missing_argument`) naming the argument
  in `details.argument`; other failures keep this repository's codes. The 128 KB cap
  measures the text as mcptool sends it (`onLine`: one line, HTML characters kept)
  and `capResult` returns the very bytes measured. Tests run on `mcptool/tooltest`
  (`clienttest_test.go`; `serveWith` turns request lines into client calls); compare
  codes whole — `invalid_arguments` contains `invalid_argument`.
- **SSLMate returns oldest first, 100 to a page, and every page counts** (an empty one too).
  The walk ends only on an empty page (the documented signal), within 5 pages for a single
  host and 3 with subdomains, plus one request to confirm the end whose issuances are kept
  (at most 600 / 400); a cut sets `truncated: "newest_missing"` and hides the latest.
- **SSLMate answers a public suffix (`com`, `co.jp`) with an empty list.** Empty is never
  worded as "nothing issued".
- **SSLMate's `bad_credentials` message quotes the leading part of the key.** No upstream
  message is passed through; `internal/upstream` builds our own.
- **SSLMate's `Link` header drops `/v1`.** Pages are built from `after=`.
- **SSLMate meters single-host and subdomain queries apart** (100 / 10 an hour); a 429
  carries `Retry-After` seconds and the allowance refills gradually. The engine blocks a kind
  until Retry-After passes (across calls — the MCP server lives for days, so blocks expire), or
  for the rest of the call after a zero remainder; an allowance-cut walk is degraded and not
  cached; a refused key stops that source for the call.
- **Validin without a window returns only a recent subset**; with one, large domains still
  miss whole months and `limited` stays false. Always `lookback=1095`; history is a sample.
- **Validin's single-host query returns no covering wildcard certificates**, has no serial
  number, and is `app.validin.com` (`api.validin.com` does not resolve).
- **Validin's 403 spends nothing; a zero-record answer spends one query.**
- **One SSLMate page of a large domain is 540-608 KB** (google.com): the MCP ceiling does real
  work. Live, google.com's 240 issuances came back as the newest 60 in 130 KB, summary whole.
- **Issuer DNs differ in format** (SSLMate `C=US, O=…`, Validin `/C=US/O=…` plus components);
  the merge compares C, O and CN.

## Decisions (from the RFP — do not silently reverse)

- SSLMate key required (keyless is personal/evaluation only); Validin only with `--history`.
- No CAA lookup (it resolves DNS — doh-lookup's job); `caa_domains` is returned for comparison.
- ASCII input only; non-ASCII is refused with "pass punycode".
- Cache: SSLMate 4 h (15 min when empty), Validin 7 days; failures never cached.
- For the organization's own work only (Validin §3(e)).
