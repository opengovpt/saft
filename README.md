# saft

Go toolkit and local auditor for Portugal's **SAF-T (PT) 1.04_01** Standard Audit File for Tax Purposes
(Portaria n.º 302/2016, `urn:OECD:StandardAuditFile-Tax:PT_1.04_01`) and **Portaria n.º 363/2010**
RSA-SHA1 document signature chains.

This is an independent open-source project of [opengov.pt](https://opengov.pt), not affiliated with or
endorsed by the Autoridade Tributária e Aduaneira (AT) or the Government of Portugal.

**Em português:** ver o [resumo](#resumo-em-português) no fim.

## On your own computer

`saftd` runs directly on your computer with a local Portuguese browser page — no Go installation needed.
Download the file for your computer from the [latest release](https://github.com/opengovpt/saft/releases)
(once published) or build from source (`cd saftd && go build .`):

| Computer | File |
| --- | --- |
| Windows (64-bit) | `saftd-windows-amd64.exe` |
| Mac (Apple Silicon) | `saftd-macos-arm64.tar.gz` |
| Mac (Intel) | `saftd-macos-amd64.tar.gz` |
| Linux (64-bit) | `saftd-linux-amd64.tar.gz` |

The binaries are not code-signed: Windows SmartScreen asks for confirmation ("More info" -> "Run anyway"),
and macOS Gatekeeper asks you to allow the app in System Settings -> Privacy & Security on the first run.
Verify downloads against `SHA256SUMS`.

Open `saftd` (running `saftd` with no arguments starts `saftd app` and opens your browser; scripts and
containers should pass an explicit subcommand such as `saftd check` or `saftd serve`):

- Listens **only on this computer** (`127.0.0.1:8080`, or a free local port if busy) and opens a local
  Portuguese audit page in your browser.
- Drag-and-drop any SAF-T (PT) XML file (up to 16 MiB on the page, preserving UTF-8, Windows-1252,
  ISO-8859-1, and ISO-8859-15 byte-for-byte; use `saftd check --max-bytes 268435456 file.xml` for larger
  annual exports above the default 64 MiB CLI limit).
- Inspect XSD 1.1 validation errors, header-total reconciliation issues, exact rational-arithmetic VAT
  breakdowns, and optional Portaria n.º 363/2010 RSA-SHA1 signature chain verification (PEM or binary
  DER `.cer` public key + optional monthly/multiannual `initialHashes` anchors).
- The local page itself runs with strict CSP (`default-src 'none'`) and makes zero external requests
  (if you manually open `/docs`, that OpenAPI viewer loads Stoplight Elements from `unpkg.com`). No
  SAF-T XML, NIF, customer record, or ledger ever leaves your computer.
- `saftd app` is meant for your own personal computer (not a shared multi-user host). It writes a
  per-run random bearer token to `saftd/app.json` inside your OS user configuration directory
  (`$XDG_CONFIG_HOME/saftd/app.json` or `~/.config/saftd/app.json` on Linux, `~/Library/Application Support/saftd/app.json` on macOS,
  `%AppData%\saftd\app.json` on Windows; mode `0600` on Unix) so `saftd mcp` connects with zero
  tokens or flags — checking an HMAC proof-of-life before sending the token.
- Copy-paste snippets under **«Ligar uma IA neste computador»** connect Claude Desktop, Claude Code,
  or Codex (`<path-to-saftd> mcp`). If building from source, copy snippets from a built binary
  (`go build .`) rather than `go run . app` whose temporary binary path disappears on exit.
- Close the window or click **«Terminar o saftd»** to shut down cleanly and remove `app.json`.

## The Go library (`github.com/opengovpt/saft`)

Dependency-free (`go 1.22`, standard library only):

- **Full SAF-T (PT) 1.04_01 schema**: `Header`, `MasterFiles` (`GeneralLedgerAccounts`, `Customer`,
  `Supplier`, `Product`, `TaxTable`), `GeneralLedgerEntries`, and all four `SourceDocuments` tables
  (`SalesInvoices`, `MovementOfGoods`, `WorkingDocuments`, `Payments`).
- **`Read` & `Write`**: parses UTF-8, Windows-1252, ISO-8859-1 and ISO-8859-15 ERP exports with
  streaming structural validation (namespace, sequence order, required elements, empty leaves, DOCTYPE
  refusal, bounded problem cap `MaxProblems = 1000`), and writes schema-compliant UTF-8 XML (refusing
  to emit invalid files).
- **`Check`**: enforces XSD element structure (rejecting unexpected attributes, element-only text, and
  out-of-order/unknown/missing elements), simpleTypes (exact ISO 3166-1 alpha-2 country & ISO 4217
  currency sets), all `<xs:unique>` and `<xs:keyref>` constraints, all XSD 1.1 `<xs:assert>` rules,
  plus documented statutory rules stricter than the XSD: Portuguese NIF mod-11 check digits (`ValidNIF`)
  on Header and PT customers/suppliers, Portaria n.º 195/2020 `ATCUD` format (`0` or `<code>-<seq>`),
  and Portaria n.º 302/2016 field 4.4.4.14.6 per-line `Tax` on `RC` cash-VAT receipts.
- **Portaria n.º 363/2010 RSA-SHA1 signature chains**: `SignHash` (1024-bit RSA), `VerifyDocumentHash`,
  `VerifyHashes` / `VerifyHashesWithOptions` / `VerifyHashesContext` (strict by default — `Hash="0"`
  requires explicit `AllowUncertified` opt-in regardless of `SoftwareCertificateNumber` or
  `SourceBilling="M"`; `AdditionalKeys` supports originating-vendor signatures on `SourceBilling="I"`
  integrated documents; per-series numeric ordering, `GrossTotal` 2-decimal normalization, `InitialHashes`
  anchors for monthly/multiannual files, and fail-closed rejection on structurally broken XML), and
  `HashCharacters` (positions 1, 11, 21, 31).
- **Exact rational-arithmetic `Summarize`**: net economic totals (subtracting credit notes), normalized
  VAT breakdown by `(TaxCountryRegion, TaxType, TaxCode, Rate)` including `TaxBase`-only lines, and
  Portaria n.º 302/2016 reconciliation (`SalesInvoices` excludes `A`/`F`; `WorkingDocuments` excludes `A`;
  `MovementOfGoods` `NumberOfMovementLines` includes `A` while `TotalQuantityIssued` excludes `A`;
  `Payments` excludes `A`; plus GL totals and per-document `NetTotal`/`TaxPayable`/`GrossTotal` vs lines).

```go
af, err := saft.Read(file) // UTF-8, Windows-1252, ISO-8859-1 or ISO-8859-15
if err != nil {
	log.Fatal(err)
}
if err := af.Check(); err != nil {
	log.Fatal(err) // saft.Problems naming every invalid field, keyref or XSD 1.1 assert
}
summary := saft.Summarize(af)
fmt.Println(summary.SalesInvoices.TotalGross, summary.VATBreakdown)
```

## Server, OpenAPI, MCP and CLI (`saftd`)

`saftd` (`github.com/opengovpt/saft/saftd`) wraps the library as a local browser app (`saftd` / `saftd app`),
an HTTP API (OpenAPI 3.1 / 3.0.3, 16 MiB body cap, bounded concurrency), a stateless MCP server (`/mcp`
with 4 MiB Streamable HTTP transport cap + stdio `saftd mcp`), and a terminal auditor (`saftd check`,
exit codes `0` valid / `1` validation failed / `2` operational error).

Note: until library `v0.1.0` is tagged, `saftd/go.mod` uses a local `replace` against `..`, so run it
from a clone of this repository. The interactive `/docs` viewer loads Stoplight Elements from `unpkg.com`.

```sh
cd saftd

# Open the local browser app (default when run with no arguments)
go run . app

# Validate, reconcile, optionally verify RSA-SHA1 hashes, and summarize from the terminal
# Exit codes: 0 = valid, 1 = SAF-T validation failed, 2 = usage/IO/parse error
# Default --max-bytes is 64 MiB; raise it (e.g. 268435456 for 256 MiB) for large annual exports
go run . check [--pub software-pubkey.pem] [--additional-pub vendor-pubkey.pem] \
  [--initial-hashes anchors.json] [--allow-uncertified] [--max-bytes 268435456] ../saft-2026-03.xml

# Serve HTTP API (OpenAPI) + MCP for multi-user or network hosts (put TLS in front)
export SAFTD_TOKEN=$(openssl rand -hex 24)
go run . serve --addr 127.0.0.1:8080

# Print OpenAPI 3.1 (or --3.0 for Postman / GPT Actions, with optional --server URL)
go run . openapi --3.0 --server https://saft.example.com

# Relay MCP over stdin/stdout (finds running saftd app automatically, or set SAFTD_TOKEN + --url)
go run . mcp
```

## Schema verification against AT's official XSD

`TestTheSchema` validates integrated (`I`), billing-only (`F`), and maximal optional-field SAF-T files
against AT's official `saftpt1.04_01.xsd` using `xmllint` and (when Python `xmlschema` is installed,
enforced in CI via `SAFT_XSD11=1`) against the full unmodified XSD 1.1 schema including all
`<xs:assert>` rules:

```sh
SAFT_XSD=/path/to/saftpt1.04_01.xsd SAFT_XSD11=1 go test -v -run TestTheSchema ./...
```

## Resumo em português

Biblioteca de código aberto, em Go, e auditor local (`saftd`) para o ficheiro **SAF-T (PT) 1.04_01**
(Portaria n.º 302/2016) e verificação das cadeias de assinatura RSA-SHA1 da **Portaria n.º 363/2010**.

- **No seu computador (`saftd`).** Abra `saftd` (ou `saftd app`) para abrir uma página local no
  navegador onde pode arrastar ficheiros XML SAF-T (UTF-8, Windows-1252, ISO-8859-1 ou ISO-8859-15),
  ver erros de estrutura e regras XSD 1.1, verificar divergências de reconciliação, consultar o
  apuramento exato de IVA por taxa, validar opcionalmente a cadeia de assinaturas RSA-SHA1 com a chave
  pública do programa de faturação e ligar assistentes de IA (Claude Desktop, Claude Code, Codex) via
  MCP sem configurar tokens. Tudo corre só no seu computador; nenhum ficheiro sai para a internet.
- **Na linha de comandos (`saftd check`).** Suporta ficheiros de grandes dimensões (limite por omissão
  de 64 MiB; passe `--max-bytes 268435456` para exportações anuais acima de 100 MiB) com códigos de saída
  `0` (válido), `1` (erros SAF-T) e `2` (erro operacional).
- **Biblioteca Go (`github.com/opengovpt/saft`).** Sem dependências externas: `Read`, `Write`, `Check`
  (incluindo validações de NIF, ATCUD, `<xs:unique>`, `<xs:keyref>` e `<xs:assert>`), `Summarize`
  (aritmética racional exata) e `SignHash` / `VerifyHashes` (Portaria n.º 363/2010).

Projeto independente da organização [opengov.pt](https://opengov.pt), sem ligação à Autoridade Tributária
e Aduaneira (AT) nem ao Governo de Portugal.

## License

Apache License 2.0. See [LICENSE](LICENSE).
