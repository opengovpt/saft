package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/saft"
)

func readSAFT(ctx context.Context, r io.Reader, limit int64) (*saft.AuditFile, error) {
	return saft.ReadLimitContext(ctx, r, limit)
}

// normalizeAuditFile replaces nil required slices with empty non-nil slices so JSON
// responses and MCP structuredContent never emit null where the OpenAPI/JSON Schema
// declares a non-nullable array.
func normalizeAuditFile(af *saft.AuditFile) {
	if af == nil {
		return
	}
	if af.MasterFiles.GeneralLedgerAccounts != nil && af.MasterFiles.GeneralLedgerAccounts.Accounts == nil {
		af.MasterFiles.GeneralLedgerAccounts.Accounts = []saft.Account{}
	}
	if af.MasterFiles.TaxTable != nil && af.MasterFiles.TaxTable.Entries == nil {
		af.MasterFiles.TaxTable.Entries = []saft.TaxTableEntry{}
	}
	if af.GeneralLedgerEntries != nil {
		for i := range af.GeneralLedgerEntries.Journals {
			j := &af.GeneralLedgerEntries.Journals[i]
			for k := range j.Transactions {
				lines := &j.Transactions[k].Lines
				if lines.DebitLines == nil {
					lines.DebitLines = []saft.DebitLine{}
				}
				if lines.CreditLines == nil {
					lines.CreditLines = []saft.CreditLine{}
				}
			}
		}
	}
	if af.SourceDocuments == nil {
		return
	}
	if si := af.SourceDocuments.SalesInvoices; si != nil {
		for i := range si.Invoices {
			inv := &si.Invoices[i]
			if inv.Lines == nil {
				inv.Lines = []saft.InvoiceLine{}
			}
			for j := range inv.Lines {
				if psn := inv.Lines[j].ProductSerialNumber; psn != nil && psn.SerialNumbers == nil {
					psn.SerialNumbers = []string{}
				}
			}
		}
	}
	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		for i := range mg.StockMovements {
			sm := &mg.StockMovements[i]
			if sm.Lines == nil {
				sm.Lines = []saft.MovementLine{}
			}
			for j := range sm.Lines {
				if psn := sm.Lines[j].ProductSerialNumber; psn != nil && psn.SerialNumbers == nil {
					psn.SerialNumbers = []string{}
				}
			}
		}
	}
	if wd := af.SourceDocuments.WorkingDocuments; wd != nil {
		for i := range wd.WorkDocuments {
			doc := &wd.WorkDocuments[i]
			if doc.Lines == nil {
				doc.Lines = []saft.WorkLine{}
			}
			for j := range doc.Lines {
				if psn := doc.Lines[j].ProductSerialNumber; psn != nil && psn.SerialNumbers == nil {
					psn.SerialNumbers = []string{}
				}
			}
		}
	}
	if pm := af.SourceDocuments.Payments; pm != nil {
		for i := range pm.Payments {
			pay := &pm.Payments[i]
			if pay.Lines == nil {
				pay.Lines = []saft.PaymentLine{}
			}
			for j := range pay.Lines {
				if pay.Lines[j].SourceDocumentIDs == nil {
					pay.Lines[j].SourceDocumentIDs = []saft.SourceDocumentID{}
				}
			}
		}
	}
}

func (s *service) registerRoutes() {
	listTags := []string{"Lists"}
	saftTags := []string{"SAF-T"}

	type listNamesOut struct {
		Body struct {
			Lists []string `json:"lists" doc:"Available SAF-T (PT) 1.04_01 code table names."`
		}
	}
	add(s, huma.Operation{
		OperationID: "list-codes",
		Method:      http.MethodGet,
		Path:        "/v1/lists",
		Tags:        listTags,
		Summary:     "List available SAF-T (PT) code tables",
		Description: "Returns the names of every official SAF-T (PT) 1.04_01 code table.",
	}, func(ctx context.Context, _ *struct{}) (*listNamesOut, error) {
		out := &listNamesOut{}
		out.Body.Lists = saft.ListNames()
		return out, nil
	})

	type getListIn struct {
		Name string `path:"name" json:"name" doc:"Code table name from list-codes."`
	}
	type getListOut struct {
		Body struct {
			Name  string      `json:"name"`
			Codes []saft.Code `json:"codes"`
		}
	}
	add(s, huma.Operation{
		OperationID: "get-list",
		Method:      http.MethodGet,
		Path:        "/v1/lists/{name}",
		Tags:        listTags,
		Summary:     "Get one SAF-T (PT) code table",
		Description: "Returns all official codes and Portuguese descriptions in the named SAF-T (PT) code table.",
	}, func(ctx context.Context, in *getListIn) (*getListOut, error) {
		codes, ok := saft.List(in.Name)
		if !ok {
			return nil, huma.Error404NotFound("unknown code list name; call list-codes to see valid names")
		}
		out := &getListOut{}
		out.Body.Name = in.Name
		out.Body.Codes = codes
		return out, nil
	})

	type xmlIn struct {
		Body struct {
			XML string `json:"xml" doc:"SAF-T (PT) 1.04_01 XML document text (UTF-8, Windows-1252, ISO-8859-1 or ISO-8859-15)."`
		}
	}

	type validateOut struct {
		Body struct {
			Valid                bool           `json:"valid"`
			Problems             []saft.Problem `json:"problems"`
			ReconciliationIssues []saft.Problem `json:"reconciliationIssues"`
		}
	}
	add(s, huma.Operation{
		OperationID: "validate",
		Method:      http.MethodPost,
		Path:        "/v1/saft/validate",
		Tags:        saftTags,
		Summary:     "Validate a SAF-T (PT) 1.04_01 XML file",
		Description: "Parses a SAF-T (PT) 1.04_01 XML document and checks XML structure, XSD rules, XSD 1.1 assertions, unique/keyref constraints and header-total reconciliation.",
	}, func(ctx context.Context, in *xmlIn) (*validateOut, error) {
		release, err := s.acquireSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		af, err := readSAFT(ctx, strings.NewReader(in.Body.XML), maxBody)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out := &validateOut{}
		out.Body.Problems = []saft.Problem{}
		if err := af.Check(); err != nil {
			var ps saft.Problems
			if errors.As(err, &ps) {
				out.Body.Problems = ps
			} else {
				out.Body.Problems = []saft.Problem{{Message: "SAF-T validation failed"}}
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sum := saft.Summarize(af)
		out.Body.ReconciliationIssues = sum.ReconciliationIssues
		out.Body.Valid = len(out.Body.Problems) == 0 && len(out.Body.ReconciliationIssues) == 0
		return out, nil
	})

	type summarizeOut struct {
		Body saft.Summary
	}
	add(s, huma.Operation{
		OperationID: "summarize",
		Method:      http.MethodPost,
		Path:        "/v1/saft/summarize",
		Tags:        saftTags,
		Summary:     "Summarize a SAF-T (PT) 1.04_01 XML file",
		Description: "Computes exact rational-arithmetic document counts, Net/Tax/Gross totals, VAT breakdown by region/code/rate, and reconciliation issues.",
	}, func(ctx context.Context, in *xmlIn) (*summarizeOut, error) {
		release, err := s.acquireSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		af, err := readSAFT(ctx, strings.NewReader(in.Body.XML), maxBody)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &summarizeOut{Body: saft.Summarize(af)}, nil
	})

	type parseOut struct {
		Body saft.AuditFile
	}
	add(s, huma.Operation{
		OperationID: "parse",
		Method:      http.MethodPost,
		Path:        "/v1/saft/parse",
		Tags:        saftTags,
		Summary:     "Parse a SAF-T (PT) 1.04_01 XML file to JSON",
		Description: "Decodes a SAF-T (PT) 1.04_01 XML document into its typed JSON AuditFile representation.",
	}, func(ctx context.Context, in *xmlIn) (*parseOut, error) {
		release, err := s.acquireSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		af, err := readSAFT(ctx, strings.NewReader(in.Body.XML), maxBody)
		if err != nil {
			return nil, err
		}
		normalizeAuditFile(af)
		return &parseOut{Body: *af}, nil
	})

	type buildIn struct {
		Body saft.AuditFile
	}
	type buildOut struct {
		Body struct {
			XML string `json:"xml" doc:"Validated SAF-T (PT) 1.04_01 XML document."`
		}
	}
	add(s, huma.Operation{
		OperationID: "build",
		Method:      http.MethodPost,
		Path:        "/v1/saft/build",
		Tags:        saftTags,
		Summary:     "Build a validated SAF-T (PT) 1.04_01 XML file from JSON",
		Description: "Validates a structured AuditFile against SAF-T (PT) 1.04_01 rules and renders schema-compliant XML.",
	}, func(ctx context.Context, in *buildIn) (*buildOut, error) {
		release, err := s.acquireSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := saft.Write(&buf, &in.Body); err != nil {
			return nil, err
		}
		out := &buildOut{}
		out.Body.XML = buf.String()
		return out, nil
	})

	type hashCharsIn struct {
		Body struct {
			Hash string `json:"hash" doc:"Base64 RSA-SHA1 document Hash (or '0')."`
		}
	}
	type hashCharsOut struct {
		Body struct {
			Characters string `json:"characters" doc:"4 statutory printed/QR hash characters (positions 1, 11, 21, 31) or '0'."`
		}
	}
	add(s, huma.Operation{
		OperationID: "hash-chars",
		Method:      http.MethodPost,
		Path:        "/v1/saft/hash-chars",
		Tags:        saftTags,
		Summary:     "Extract the 4 statutory hash characters",
		Description: "Extracts characters at positions 1, 11, 21 and 31 of a Portaria n.º 363/2010 RSA-SHA1 document hash.",
	}, func(ctx context.Context, in *hashCharsIn) (*hashCharsOut, error) {
		chars := saft.HashCharacters(in.Body.Hash)
		if chars == "" {
			return nil, huma.Error422UnprocessableEntity("hash must be '0' or at least 31 characters long")
		}
		out := &hashCharsOut{}
		out.Body.Characters = chars
		return out, nil
	})

	type verifyHashesIn struct {
		Body struct {
			XML                     string            `json:"xml" doc:"SAF-T (PT) 1.04_01 XML document."`
			PublicKeyPEM            string            `json:"publicKeyPEM" doc:"Billing software vendor's PEM-encoded RSA public key or X.509 certificate."`
			AdditionalPublicKeysPEM []string          `json:"additionalPublicKeysPEM,omitempty" doc:"Optional originating-software RSA public keys (PEM) for integrated (SourceBilling='I') documents."`
			InitialHashes           map[string]string `json:"initialHashes,omitempty" doc:"Optional prior-document anchor hashes keyed by '<Type> <Series>' (e.g. 'FT A2026') for monthly or multiannual SAF-T slices."`
			AllowUncertified        bool              `json:"allowUncertified,omitempty" doc:"Explicitly allow Hash='0' documents to be skipped before the first signed document in a series. Defaults to false (strict)."`
		}
	}
	type verifyHashesOut struct {
		Body saft.HashCheckResult
	}
	add(s, huma.Operation{
		OperationID: "verify-hashes",
		Method:      http.MethodPost,
		Path:        "/v1/saft/verify-hashes",
		Tags:        saftTags,
		Summary:     "Verify Portaria 363/2010 RSA-SHA1 document hash chains",
		Description: "Verifies the RSA-SHA1 signature chain across SalesInvoices, MovementOfGoods and WorkingDocuments in a SAF-T XML file.",
	}, func(ctx context.Context, in *verifyHashesIn) (*verifyHashesOut, error) {
		release, err := s.acquireSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		af, err := readSAFT(ctx, strings.NewReader(in.Body.XML), maxBody)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pub, err := saft.ParseRSAPublicKey([]byte(in.Body.PublicKeyPEM))
		if err != nil {
			return nil, huma.Error422UnprocessableEntity("invalid RSA public key PEM")
		}
		var addKeys []*rsa.PublicKey
		for _, kpem := range in.Body.AdditionalPublicKeysPEM {
			ak, err := saft.ParseRSAPublicKey([]byte(kpem))
			if err != nil {
				return nil, huma.Error422UnprocessableEntity("invalid additional RSA public key PEM")
			}
			addKeys = append(addKeys, ak)
		}
		opts := saft.VerifyHashesOptions{
			InitialHashes:    in.Body.InitialHashes,
			AllowUncertified: in.Body.AllowUncertified,
			AdditionalKeys:   addKeys,
		}
		return &verifyHashesOut{Body: saft.VerifyHashesContext(ctx, af, pub, opts)}, nil
	})
}
