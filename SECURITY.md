# Security

saft reads, validates, summarizes and writes Portugal's SAF-T (PT) 1.04_01 XML files, which hold
company accounting ledgers, customer and supplier NIFs, addresses and invoices. Report any weakness
privately.

## Reporting

Use **Report a vulnerability** on this repository's Security tab. GitHub keeps the report private
between you and the maintainers. Do not open a public issue for it. Leave real taxpayer NIFs,
customer details and invoices out of the report, and describe the problem with made-up values.

We answer within a week, and say what we will do and when.

Examples of what to report:

- `Write` emitting an invalid SAF-T file despite `Check` passing, or letting text fields alter XML
  structure;
- `VerifyHashes` accepting a forged or broken Portaria n.º 363/2010 RSA-SHA1 signature chain;
- `saftd` leaking NIFs, invoice details or bearer tokens in logs or error responses;
- unbounded memory or CPU use when parsing a crafted XML file.

## Using saft safely

- The core library makes no network calls and keeps no files on disk.
- `Read` rejects XML files larger than 64 MiB by default (use `ReadLimit` to adjust) and disables
  external entities.
- Only the latest release gets fixes.
