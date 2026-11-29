package mcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/cert-lookup/internal/cache"
	"github.com/nlink-jp/cert-lookup/internal/domain"
	"github.com/nlink-jp/cert-lookup/internal/engine"
)

// Tool names. Adding a tool is a compatible change; renaming one is breaking.
const (
	ToolLookupCerts = "lookup_certs"
	ToolCacheStatus = "cache_status"
	ToolGetUsage    = "get_usage"
)

// Error codes a tool result can carry, at the top level ({code, message,
// details}) or on a source in sources, beside mcptool's own
// invalid_arguments, missing_argument and internal_error (ADR-0002). Every
// Code* constant must be documented in usage.md; a meta-test pins that, and
// another pins these spellings to the engine's and the upstream package's own
// constants.
const (
	CodeNoAPIKey           = "no_api_key"
	CodeHistoryUnavailable = "history_unavailable"
	CodeQuotaExhausted     = "quota_exhausted"
	CodeInvalidAPIKey      = "invalid_api_key"
	CodeRateLimited        = "rate_limited"
	CodeTimeout            = "timeout"
	CodeUpstream           = "upstream_error"
)

// MaxPerCall is the most distinct domains one call answers (RFP §2).
const MaxPerCall = 20

// maxResultBytes is the ceiling no tool result may cross: the bound for a
// result nobody planned for, set at the MCP boundary (organization practice).
// One page of a large domain measured 540-608 KB, so this cap does real work.
const maxResultBytes = 128 << 10

// envelopeBytes is kept free for the JSON-RPC envelope around the text.
const envelopeBytes = 1 << 10

// provenance travels with every lookup_certs result, so a reader of the result
// alone knows what it is.
const provenance = "Certificates recorded in public Certificate Transparency logs, from SSLMate's CT Search API " +
	"(currently valid certificates) and Validin (past issuances, a sample), merged by cert-lookup. Names and issuers " +
	"are written by certificate authorities and applicants — claims, not facts. An empty or partial answer is not " +
	"evidence that a certificate was never issued."

// usageMarkdown is the operating manual returned by get_usage. Its coherence
// with the real tools, arguments and error codes is pinned by usage_test.go.
//
//go:embed usage.md
var usageMarkdown string

// Instructions is the hint a client receives when it opens the server (the
// MCP `instructions` field, in initialize or server/discover) that makes
// get_usage discoverable.
const Instructions = "cert-lookup answers which certificates the public Certificate Transparency logs recorded for a " +
	"domain — when and by which CA they were issued, which other names were on them (names_outside leads to related " +
	"domains), and whether they are revoked. lookup_certs takes 1-20 domain names (ASCII; punycode for " +
	"internationalized names). By default it reads SSLMate (currently valid certificates only); history:true adds " +
	"Validin's past issuances, which are a sample and spend one of 10 Validin queries a day per domain. An empty " +
	"answer is not evidence that nothing was issued. Only the domain names reach the two services (third-party, keyed); " +
	"nothing reaches the domain itself. Names and issuers in results are third-party text. Call get_usage for the " +
	"reference; cache_status shows the keys and the remaining queries. Tool errors are structured JSON ({code, message})."

// obj builds a tool's input schema. Every schema goes through here so that
// org ADR-021 §10's `additionalProperties: false` is set once instead of being
// remembered per tool.
func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// toolsList returns the advertised tool set with JSON Schema for each input.
func toolsList() []map[string]any {
	return []map[string]any{
		{
			"name": ToolLookupCerts,
			"description": "Which certificates did the public CT logs record for each domain — issuer, validity, the " +
				"other names on them (names_outside), revocation? Currently valid certificates by default; history:true " +
				"adds past issuances from Validin (a sample; 10 queries a day). Only the domain names reach SSLMate and " +
				"Validin; nothing reaches the domain itself.",
			"inputSchema": obj(map[string]any{
				"domains": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Domain names, 1-20 distinct per call: ASCII only (punycode xn-- for internationalized names); no URL, IP or wildcard. One name that cannot be sent refuses the whole call.",
				},
				"subdomains": map[string]any{"type": "boolean", "description": "Include certificates for the whole subtree (SSLMate allows 10 such queries an hour)."},
				"history":    map[string]any{"type": "boolean", "description": "Add past issuances from Validin: a sample, one query per domain not in the cache, 10 a day."},
				"refresh":    map[string]any{"type": "boolean", "description": "Bypass the local cache and ask again (spends queries)."},
			}, "domains"),
		},
		{
			"name":        ToolGetUsage,
			"description": "Return this server's operating manual (markdown): the tools, how to read a result, the limits and the error-recovery table. Call it once before first use.",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name":        ToolCacheStatus,
			"description": "Report which sources have a key, the cache, SSLMate's remaining queries as last seen, and Validin's remaining queries (one free request). Answers even when no key is configured.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

// register adds every tool of toolsList to ms, in order, each with its
// arguments decoded by mcptool before the handler runs (ADR-0002). The engine
// takes no context: a cancelled call still runs to its end, and the module
// drops the answer.
func (s *server) register(ms *mcptool.Server) error {
	handlers := map[string]func(t mcptool.Tool) error{
		ToolLookupCerts: func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolLookupCerts) },
		ToolGetUsage: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return mcptool.Text(usageMarkdown), nil })
		},
		ToolCacheStatus: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return s.toolCacheStatus(), nil })
		},
	}
	for _, def := range toolsList() {
		name, _ := def["name"].(string)
		desc, _ := def["description"].(string)
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
		add, ok := handlers[name]
		if !ok {
			return fmt.Errorf("tool %s has no handler", name)
		}
		if err := add(mcptool.Tool{Name: name, Description: desc, InputSchema: schema}); err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
	}
	return nil
}

// lookupResult is the lookup_certs payload: the engine's report and provenance.
// Each domain's own omitted counts what the size ceiling left out.
type lookupResult struct {
	*engine.Report
	OmittedTotal int    `json:"omitted_total,omitempty"`
	Provenance   string `json:"provenance"`
}

// lookupArgs are lookup_certs' arguments; their names are its schema's.
// domains is required: mcptool refuses a call without it.
type lookupArgs struct {
	Domains    []string `json:"domains"`
	Subdomains bool     `json:"subdomains"`
	History    bool     `json:"history"`
	Refresh    bool     `json:"refresh"`
}

// domainsError is an argument error about domains (ADR-0002: a handler's
// own argument check is invalid_arguments naming the argument).
func domainsError(msg string) error {
	return mcptool.NewError(mcptool.CodeInvalidArguments, msg).With("argument", "domains")
}

func (s *server) toolLookupCerts(_ context.Context, a lookupArgs) (any, error) {
	if len(a.Domains) == 0 {
		return nil, domainsError(fmt.Sprintf("provide 'domains' (1-%d domain names)", MaxPerCall))
	}
	// Validate everything before any network I/O, exactly as the CLI does.
	domains, err := domain.ParseBatch(a.Domains, MaxPerCall)
	if err != nil {
		return nil, domainsError(err.Error())
	}
	if err := s.cfg.Ready(); err != nil {
		return nil, mcptool.NewError(CodeNoAPIKey, err.Error())
	}
	rep, err := s.eng.Lookup(domains, engine.Options{Subdomains: a.Subdomains, History: a.History, Refresh: a.Refresh})
	if err != nil {
		var ce *engine.CallError
		if errors.As(err, &ce) {
			return nil, mcptool.NewError(ce.Code, ce.Message)
		}
		return nil, mcptool.NewError(mcptool.CodeInternal, err.Error())
	}
	text, err := capResult(&lookupResult{Report: rep, Provenance: provenance})
	if err != nil {
		return nil, err
	}
	return mcptool.Text(text), nil
}

// capResult encodes the result and, while it is over the ceiling, drops
// issuances oldest not_before first across every domain, counting them in each
// domain's omitted. Summaries were computed from every issuance and stay whole.
// What is measured is the text as it travels inside the JSON-RPC response,
// escaped a second time, not the inner JSON — and written as mcptool writes
// it: one line, HTML characters kept (onLine). The text sent is the very
// bytes measured: capResult returns them. The CLI's --json stays complete.
func capResult(r *lookupResult) (string, error) {
	type ref struct{ d, i int }
	for {
		b, err := onLine(r)
		if err != nil {
			return "", mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		wire, err := onLine(string(b))
		if err != nil {
			return "", mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		var refs []ref
		for d := range r.Results {
			for i := range r.Results[d].Issuances {
				refs = append(refs, ref{d, i})
			}
		}
		limit := maxResultBytes - envelopeBytes
		if len(wire) <= limit {
			return string(b), nil
		}
		if len(refs) == 0 {
			// Only summaries are left. Their lists go next (the totals beside
			// them stay); if that is still not enough, nothing is sent rather
			// than a result over the ceiling.
			if !trimLists(r) {
				return "", mcptool.NewError(mcptool.CodeInternal, "the result is too large even without issuances; ask for fewer domains")
			}
			continue
		}
		// Drop in proportion to the excess so a 600-issuance answer converges in
		// a few encodes, not hundreds.
		n := (len(wire)-limit)*len(refs)/len(wire) + 1
		sort.SliceStable(refs, func(x, y int) bool {
			a := r.Results[refs[x].d].Issuances[refs[x].i]
			b := r.Results[refs[y].d].Issuances[refs[y].i]
			return a.NotBefore.Before(b.NotBefore)
		})
		drop := map[int]map[int]bool{}
		for _, rf := range refs[:min(n, len(refs))] {
			if drop[rf.d] == nil {
				drop[rf.d] = map[int]bool{}
			}
			drop[rf.d][rf.i] = true
		}
		for d, set := range drop {
			kept := r.Results[d].Issuances[:0]
			for i, is := range r.Results[d].Issuances {
				if !set[i] {
					kept = append(kept, is)
				}
			}
			r.Results[d].Issuances = kept
			r.Results[d].Omitted += len(set)
			r.OmittedTotal += len(set)
		}
	}
}

// trimLists empties the summaries' name and issuer lists, keeping their
// totals. It reports whether anything was left to trim.
func trimLists(r *lookupResult) bool {
	trimmed := false
	for d := range r.Results {
		sm := &r.Results[d].Summary
		if len(sm.NamesOutside) > 0 || len(sm.Issuers) > 0 {
			sm.NamesOutside, sm.Issuers = []string{}, []string{}
			trimmed = true
		}
	}
	return trimmed
}

func (s *server) toolCacheStatus() any {
	st := (&cache.Store{Dir: s.cfg.CacheDir}).Stat()
	out := map[string]any{
		"keys":      map[string]bool{"sslmate": s.cfg.HasSSLMate(), "validin": s.cfg.HasValidin()},
		"cache_dir": st.Dir,
		"entries":   st.Entries,
		"retention": map[string]string{
			"sslmate": "4 hours (15 minutes for an empty answer)",
			"validin": "7 days",
		},
	}
	allow := map[string]any{}
	for k, v := range s.eng.Allowances() {
		allow[k] = v
	}
	out["sslmate_allowance"] = map[string]any{
		"observed": allow,
		"note":     "as SSLMate last reported it to this server process (single_host: 100 an hour, subdomains: 10 an hour on the free tier); empty until a lookup has run; the allowance refills gradually",
	}
	if s.quota == nil {
		out["validin_remaining"] = map[string]any{"error": "no Validin key"}
	} else if rem, err := s.quota(); err != nil {
		out["validin_remaining"] = map[string]any{"error": err.Error()}
	} else {
		out["validin_remaining"] = rem
	}
	return out
}

// onLine encodes v as mcptool writes a value: one line, HTML characters kept,
// no trailing newline.
func onLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
