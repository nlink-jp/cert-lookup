// Package mcp is cert-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp (ADR-0001) and built on nlink-jp/mcptool's
// tool conventions (ADR-0002), answering
// lookup_certs, cache_status and get_usage over the same engine the CLI uses.
//
// This package is where the response budget lives: lookup_certs's result is
// encoded compactly and, if it would cross 128 KB, loses issuances oldest
// first across every domain, counted in each domain's omitted (one page of a
// large domain measured 540-608 KB). Summaries are computed from everything and
// stay whole. The CLI's --json is never cut.
//
// get_usage is canonical: the embedded usage.md is what an agent reads before
// its first call, and meta-tests pin it to the tools, arguments and error
// codes. Tool errors are structured JSON ({code, message, details}), returned as
// results rather than protocol errors so that the model sees them. mcptool
// decodes the arguments before a tool runs: an undeclared argument is refused by
// name (invalid_arguments), for every tool including those that take none. Domains are validated exactly as the CLI
// validates them (domain.ParseBatch) before anything is sent. The server ends at
// end of input (answering every request that arrived) or on SIGINT/SIGTERM.
package mcp
