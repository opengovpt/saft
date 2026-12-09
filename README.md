# saft

Go toolkit for Portugal's **SAF-T (PT) 1.04_01** Standard Audit File for Tax Purposes (Portaria n.º 302/2016, `urn:OECD:StandardAuditFile-Tax:PT_1.04_01`):

- **Core Go library (`github.com/opengovpt/saft`)** — dependency-free (`go 1.22`, stdlib only):
  - **Full SAF-T (PT) 1.04_01 schema**: `Header`, `MasterFiles` (`GeneralLedgerAccounts`, `Customer`, `Supplier`, `Product`, `TaxTable`), `GeneralLedgerEntries`, and all four `SourceDocuments` tables (`SalesInvoices`, `MovementOfGoods`, `WorkingDocuments`, `Payments`).
  - **`Read` & `Write`**: parses both UTF-8 and Windows-1252 / ISO-8859-1 ERP exports with zero external dependencies, and writes schema-compliant XML (refusing to emit invalid files).
  - **`Check`**: enforces XSD simpleTypes, all `<xs:unique>` and `<xs:keyref>` constraints, AND all XSD 1.1 `<xs:assert>` rules (taxonomy/grouping hierarchy, zero-VAT exemption reason & M-code pairing, `TaxBase` rules, `RC` payment tax rules).
  - **Portaria n.º 363/2010 RSA-SHA1 signature chains**: `SignHash`, `VerifyDocumentHash`, `VerifyHashes` across series, and `HashCharacters` (positions 1, 11, 21, 31).
  - **Exact rational-arithmetic `Summarize`**: document counts by type/status, Net/Tax/Gross totals, VAT breakdown by `(TaxCountryRegion, TaxType, TaxCode, Rate)`, and header-total reconciliation (excluding `A` and `F` documents per Portaria n.º 302/2016).
- **`saftd` (`github.com/opengovpt/saft/saftd`)** — local HTTP API (OpenAPI 3.1 / 3.0.3), MCP server (`/mcp` + stdio `saftd mcp`), and terminal auditor (`saftd check [--pub key.pem] <file.xml>`).

> **Projeto comunitário / Community project:** Ferramentas de código aberto da organização [opengov.pt](https://opengov.pt), sem ligação à Autoridade Tributária e Aduaneira (AT) nem ao Governo de Portugal.

## Library quickstart

```go
af, err := saft.Read(file) // UTF-8 or Windows-1252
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
go run ./saftd check [--pub software-pubkey.pem] saft-2026-03.xml

# Serve HTTP API (OpenAPI) + MCP server locally
export SAFTD_TOKEN=$(openssl rand -hex 24)
go run ./saftd serve --addr 127.0.0.1:8080

# Print OpenAPI 3.1 (or add --3.0 for OpenAPI 3.0.3)
go run ./saftd openapi

# Relay MCP over stdin/stdout for AI clients
SAFTD_TOKEN=... go run ./saftd mcp --url http://127.0.0.1:8080/mcp
```

## Schema verification against AT's official XSD

`TestTheSchema` validates both a full Integrated (`I`) SAF-T file and a Billing (`F`) file against AT's official `saftpt1.04_01.xsd` using `xmllint`:

```sh
SAFT_XSD=/path/to/saftpt1.04_01.xsd go test -v -run TestTheSchema ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
