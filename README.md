# saft

Go toolkit for Portugal's **SAF-T (PT) 1.04_01** Standard Audit File for Tax Purposes (Portaria n.º 302/2016, `urn:OECD:StandardAuditFile-Tax:PT_1.04_01`):

- **Core Go library (`github.com/opengovpt/saft`)** — dependency-free (`go 1.22`, stdlib only):
  - **Full SAF-T (PT) 1.04_01 schema**: `Header`, `MasterFiles` (`GeneralLedgerAccounts`, `Customer`, `Supplier`, `Product`, `TaxTable`), `GeneralLedgerEntries`, and all four `SourceDocuments` tables (`SalesInvoices`, `MovementOfGoods`, `WorkingDocuments`, `Payments`).
  - **`Read` & `Write`**: parses UTF-8, Windows-1252, ISO-8859-1 and ISO-8859-15 ERP exports with streaming structural validation (namespace, sequence order, required elements, empty leaves, DOCTYPE refusal, bounded problem cap `MaxProblems = 1000`), and writes schema-compliant UTF-8 XML (refusing to emit invalid files).
  - **`Check`**: enforces XSD element structure (rejecting unexpected attributes, element-only text, and out-of-order/unknown/missing elements), simpleTypes (exact ISO 3166-1 alpha-2 country & ISO 4217 currency sets), all `<xs:unique>` and `<xs:keyref>` constraints, all XSD 1.1 `<xs:assert>` rules, plus documented statutory rules stricter than the XSD: Portuguese NIF mod-11 check digits (`ValidNIF`) on Header and PT customers/suppliers, Portaria n.º 195/2020 `ATCUD` format (`0` or `<code>-<seq>`), and Portaria n.º 302/2016 field 4.4.4.14.6 per-line `Tax` on `RC` cash-VAT receipts.
  - **Portaria n.º 363/2010 RSA-SHA1 signature chains**: `SignHash` (1024-bit RSA), `VerifyDocumentHash`, `VerifyHashes` / `VerifyHashesWithOptions` / `VerifyHashesContext` (strict by default — `Hash="0"` requires explicit `AllowUncertified` opt-in regardless of `SoftwareCertificateNumber` or `SourceBilling="M"`; `AdditionalKeys` supports originating-vendor signatures on `SourceBilling="I"` integrated documents; per-series numeric ordering, `GrossTotal` 2-decimal normalization, `InitialHashes` anchors for monthly/multiannual files, and fail-closed rejection on structurally broken XML), and `HashCharacters` (positions 1, 11, 21, 31).
  - **Exact rational-arithmetic `Summarize`**: net economic totals (subtracting credit notes), normalized VAT breakdown by `(TaxCountryRegion, TaxType, TaxCode, Rate)` including `TaxBase`-only lines, and Portaria n.º 302/2016 reconciliation (`SalesInvoices` excludes `A`/`F`; `WorkingDocuments` excludes `A`; `MovementOfGoods` `NumberOfMovementLines` includes `A` while `TotalQuantityIssued` excludes `A`; `Payments` excludes `A`; plus GL totals and per-document `NetTotal`/`TaxPayable`/`GrossTotal` vs lines).
- **`saftd` (`github.com/opengovpt/saft/saftd`)** — local HTTP API (OpenAPI 3.1 / 3.0.3, 16 MiB body cap, bounded concurrency), MCP server (`/mcp` with 4 MiB Streamable HTTP transport cap + stdio `saftd mcp`), and terminal auditor (`saftd check`, exit codes `0` valid / `1` validation failed / `2` operational error).

> **Projeto comunitário / Community project:** Ferramentas de código aberto da organização [opengov.pt](https://opengov.pt), sem ligação à Autoridade Tributária e Aduaneira (AT) nem ao Governo de Portugal.

## Library quickstart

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

## Running `saftd`

```sh
# Validate, reconcile and summarize a SAF-T XML file from the terminal
# Exit codes: 0 = valid, 1 = SAF-T validation failed, 2 = usage/IO/parse error
cd saftd
go run . check [--pub software-pubkey.pem] [--additional-pub vendor-pubkey.pem] [--initial-hashes anchors.json] [--allow-uncertified] [--max-bytes 67108864] ../saft-2026-03.xml

# Serve HTTP API (OpenAPI) + MCP server locally
export SAFTD_TOKEN=$(openssl rand -hex 24)
go run . serve --addr 127.0.0.1:8080

# Print OpenAPI 3.1 (or add --3.0 for OpenAPI 3.0.3)
go run . openapi

# Relay MCP over stdin/stdout for AI clients
SAFTD_TOKEN=... go run . mcp --url http://127.0.0.1:8080/mcp
```

## Schema verification against AT's official XSD

`TestTheSchema` validates integrated (`I`), billing-only (`F`), and maximal optional-field SAF-T files against AT's official `saftpt1.04_01.xsd` using `xmllint` and (when Python `xmlschema` is installed, enforced in CI via `SAFT_XSD11=1`) against the full unmodified XSD 1.1 schema including all `<xs:assert>` rules:

```sh
SAFT_XSD=/path/to/saftpt1.04_01.xsd SAFT_XSD11=1 go test -v -run TestTheSchema ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
