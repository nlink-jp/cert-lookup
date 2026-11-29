# ADR-0002: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | cert-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/cert-lookup#2 |

## Context

ADR-0001 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`toolResult`・`textResult`・ディスパッチ）と `errorResult`・`jsonResult`
- `decodeArgs`・`jsonNames`
- 起動の差し替え口（`notifyContext`）
- 探り 3 種と管の上のクライアントの試験

cert-lookup は家系 B（構造化されたエラーと応答の上限を持つ lookup）の一員で、参照実装は shodan-lookup（その ADR-0002）である。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - `lookup_certs` は、引数の構造体を `mcptool.Add` で登録する。
   - `get_usage`・`cache_status` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持つので、そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_input`・`invalid_domain`・`too_many_domains` の 3 つのコードから、mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| `domains` が無い・`null` | `invalid_input` | `missing_argument`（mcptool） | `argument: "domains"` |
| `domains` が空 | `invalid_input` | `invalid_arguments` | `argument: "domains"` |
| 未知の名前・型の誤り | `invalid_input` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| 送れない名前（ASCII でない・URL・IP・ワイルドカード・形の誤り） | `invalid_domain` | `invalid_arguments` | `argument: "domains"` |
| 20 を超える名前 | `too_many_domains` | `invalid_arguments` | `argument: "domains"` |

   - 名前の誤りと数の超過は、コードでは分けなくなる。文言が分ける（「…at most 20 distinct domain names per call」など、いまの文のまま）。どちらも回復は「`domains` を直す」で、説明書の表もそう書く。
   - ほかのコード（`no_api_key`・`history_unavailable`・`quota_exhausted`・`invalid_api_key`・`rate_limited`・`timeout`・`upstream_error`・`internal_error`）と文言は、いまのまま。`internal_error` は mcptool のものになる。
   - 空の `domains` の文言（`provide 'domains' (1-20 domain names)`）は、いまのまま。`domains` の無い呼び出しは mcptool が断るので、文言が mcptool の `missing required argument "domains"` になる。
3. **応答の上限（方針 §1）**: 128 KiB の上限はこのリポに残す。測るのは、いまと同じく JSON-RPC の応答の中でもう一度逃がされた文字列だが、mcptool の書き方（1 行、HTML の文字を逃がさない）で測る（`onLine`）。いまは `json.Marshal` で測っていたので、`<`・`>`・`&` を 6 バイトに数えていた。測ったバイト列を `mcptool.Text` で返す。
4. **起動（方針 §2.3）**: `runMCP` は `mcp.New(opts)` でサーバを作り、`serve.Run` に `serve.Options{Stdin: stdin, Stdout: stdout}` を渡して動かす。`notifyContext` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行う。ログ（Warn 以上を `Options.Log` へ）は `mcptool.Options.Logger` で渡す。`Workers` 1・`QueueDepth` 256 は mcptool の既定で、いままでの値と同じである（ADR-0001 の決定 2）。
5. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`serveWith`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と `tooltest.SchemaContract` を 1 本置く（パスを返すツールは無い）。
   - オブジェクトでない引数の試験は消す（nlink-jp/mcp が試験している）。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.2.0。鍵を外して走らせ、外へは何も出ない）。
   - live の e2e（`make e2e`）は走らせない。Validin の 1 日 10 回の枠を使い、MCP のコードを照らしてもいない。
6. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（下限は v0.1.1。ADR-031 §3）。
7. **版**: minor を上げる（v0.3.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（`cache_status` の字下げをやめる。`lookup_certs` はいまも 1 行）。値は同じ。
- `<`・`>`・`&` が逃がされずに届く。証明書の名前、発行者の名前と DN など、CA と申請者の書いた文字列の `<`・`>`・`&` が、`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。呼び出し側のドメインの文字列を写すエラーの文も同じ。そのぶん、上限に入る量がわずかに増える（上の 3）。
- 引数の誤りのコードが、上の表のとおり `invalid_arguments`・`missing_argument` になり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 結果を書き出せないときの文言が、`encode result: …` から mcptool の `the result could not be encoded` になる（コードは同じ `internal_error`）。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合（移行で閉じる）

- 上限を `json.Marshal` で測っていたため、送る形（HTML の文字を逃がさない）より大きく数え、上限より手前で発行の記録を落としていた（上の 3）。

## Consequences

- `internal/mcp` には、ツール・スキーマ・コードの一覧・応答の上限だけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| `invalid_domain`・`too_many_domains` を残す | 引数の誤りを 1 つのコードで扱う、という組織の決めごと（方針 §2.2）に外れる。回復の手も同じ |

## References

- 組織 ADR-031、ADR-030、ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`、`docs/ja/design.ja.md` §5.1
- ADR-0001、shodan-lookup の ADR-0002
- issue nlink-jp/cert-lookup#2
