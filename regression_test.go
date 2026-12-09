package saft_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"github.com/opengovpt/saft"
)

func TestAdversarialStructValidation(t *testing.T) {
	rep := func(n int) string { return strings.Repeat("x", n) }

	cases := []struct {
		name string
		mut  func(*saft.AuditFile)
	}{
		{"InvoiceStatus.Reason>50", func(af *saft.AuditFile) { af.SourceDocuments.SalesInvoices.Invoices[0].DocumentStatus.Reason = rep(51) }},
		{"InvoiceLine.SettlementAmount", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].SettlementAmount = "abc"
		}},
		{"InvoiceTotals.Settlement", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.Settlements = []saft.Settlement{{SettlementAmount: "abc"}}
		}},
		{"InvoiceTotals.PaymentMechanism", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.Payments = []saft.PaymentMethod{{PaymentMechanism: "XX", PaymentAmount: "1.00", PaymentDate: "2026-03-10"}}
		}},
		{"PaymentMethod.PaymentDate", func(af *saft.AuditFile) {
			af.SourceDocuments.Payments.Payments[0].PaymentMethods[0].PaymentDate = "bad"
		}},
		{"ShipTo.EmptyAddress", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].ShipTo = &saft.ShippingPoint{Address: &saft.Address{}}
		}},
		{"InvoiceLine.References", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].References = []saft.Reference{{Reference: rep(61)}}
		}},
		{"InvoiceLine.OrderReferences", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].OrderReferences = []saft.OrderReference{{OrderDate: "bad"}}
		}},
		{"InvoiceLine.CustomsInformation", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].CustomsInformation = &saft.CustomsInformation{ARCNos: []string{rep(22)}}
		}},
		{"InvoiceLine.EmptySerials", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].ProductSerialNumber = &saft.ProductSerialNumber{}
		}},
		{"StockMovement.HashEmpty", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].Hash = "" }},
		{"StockMovement.HashControl", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].HashControl = "abc" }},
		{"StockMovement.SourceID", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].SourceID = "" }},
		{"StockMovement.Period", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].Period = 13 }},
		{"StockMovement.EACCode", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].EACCode = "abc" }},
		{"StockMovement.Comments", func(af *saft.AuditFile) {
			af.SourceDocuments.MovementOfGoods.StockMovements[0].MovementComments = rep(61)
		}},
		{"StockMovement.ATDocCodeID", func(af *saft.AuditFile) { af.SourceDocuments.MovementOfGoods.StockMovements[0].ATDocCodeID = rep(201) }},
		{"MovementLine.LineNumber", func(af *saft.AuditFile) {
			af.SourceDocuments.MovementOfGoods.StockMovements[0].Lines[0].LineNumber = -1
		}},
		{"MovementLine.UnitOfMeasure", func(af *saft.AuditFile) {
			af.SourceDocuments.MovementOfGoods.StockMovements[0].Lines[0].UnitOfMeasure = ""
		}},
		{"WorkDocument.HashEmpty", func(af *saft.AuditFile) { af.SourceDocuments.WorkingDocuments.WorkDocuments[0].Hash = "" }},
		{"WorkDocument.TransactionID", func(af *saft.AuditFile) { af.SourceDocuments.WorkingDocuments.WorkDocuments[0].TransactionID = "bad" }},
		{"Payment.SourceID", func(af *saft.AuditFile) { af.SourceDocuments.Payments.Payments[0].SourceID = "" }},
		{"Payment.Description", func(af *saft.AuditFile) { af.SourceDocuments.Payments.Payments[0].Description = rep(201) }},
		{"PaymentTotals.SettlementEmpty", func(af *saft.AuditFile) {
			af.SourceDocuments.Payments.Payments[0].DocumentTotals.Settlement = &saft.PaymentSettlement{}
		}},
		{"Customer.Contact", func(af *saft.AuditFile) { af.MasterFiles.Customers[0].Contact = rep(51) }},
		{"Customer.Country=ZZ", func(af *saft.AuditFile) {
			af.MasterFiles.Customers[0].BillingAddress.Country = "ZZ"
			af.MasterFiles.Customers[0].CustomerTaxID = "ES123"
		}},
		{"Header.Country=ZZ", func(af *saft.AuditFile) { af.Header.CompanyAddress.Country = "ZZ" }},
		{"Header.NIF=999999990", func(af *saft.AuditFile) { af.Header.TaxRegistrationNumber = saft.ConsumidorFinal }},
		{"CurrencyCode=ABC", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.Currency = &saft.Currency{CurrencyCode: "ABC", CurrencyAmount: "1.00", ExchangeRate: "1"}
		}},
		{"TaxCountryRegion=ZZ", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].Tax.TaxCountryRegion = "ZZ"
		}},
		{"DateTime.SingleDigitHour", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].SystemEntryDate = "2026-03-10T9:00:00"
		}},
		{"DateTime.CommaFraction", func(af *saft.AuditFile) {
			af.SourceDocuments.SalesInvoices.Invoices[0].SystemEntryDate = "2026-03-10T10:00:00,5"
		}},
		{"Invoice.MovementStartTime", func(af *saft.AuditFile) { af.SourceDocuments.SalesInvoices.Invoices[0].MovementStartTime = "garbage" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			af := sampleIntegratedAuditFile(t, nil)
			tc.mut(af)
			var buf bytes.Buffer
			if err := saft.Write(&buf, af); err == nil {
				t.Fatalf("Write unexpectedly accepted invalid %s", tc.name)
			}
		})
	}
}

func TestATCUDZeroAndXSDLexicalForms(t *testing.T) {
	af := sampleIntegratedAuditFile(t, nil)
	// Portaria 302/2016 4.1.4.2 permits ATCUD="0" and validation codes >= 8 chars.
	af.SourceDocuments.SalesInvoices.Invoices[0].ATCUD = "0"
	af.SourceDocuments.SalesInvoices.Invoices[1].ATCUD = "ABCDEFGHJ-2"
	af.SourceDocuments.SalesInvoices.Invoices[0].InvoiceDate = "2026-03-10Z"
	af.SourceDocuments.SalesInvoices.Invoices[0].SystemEntryDate = "2026-03-10T24:00:00"
	af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].Quantity = ".5"
	af.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].CreditAmount = " +100.00 "
	if err := af.Check(); err != nil {
		t.Fatalf("expected valid Portaria/XSD lexical forms, got %v", err)
	}
}

func TestAdversarialXMLStructureRejections(t *testing.T) {
	var base bytes.Buffer
	if err := saft.Write(&base, sampleIntegratedAuditFile(t, nil)); err != nil {
		t.Fatal(err)
	}
	xmlStr := base.String()

	cases := []struct {
		name string
		mut  func(string) string
	}{
		{"wrong-namespace", func(s string) string {
			return strings.ReplaceAll(s, saft.Namespace, "urn:OECD:StandardAuditFile-Tax:PT_1.03_01")
		}},
		{"missing-namespace", func(s string) string {
			return strings.ReplaceAll(s, ` xmlns="`+saft.Namespace+`"`, "")
		}},
		{"unknown-element", func(s string) string {
			return strings.Replace(s, "<CompanyName>", "<Evil>x</Evil><CompanyName>", 1)
		}},
		{"out-of-order-header", func(s string) string {
			return strings.Replace(s,
				"<TaxAccountingBasis>I</TaxAccountingBasis>\n    <CompanyName>Empresa Exemplo, Lda.</CompanyName>",
				"<CompanyName>Empresa Exemplo, Lda.</CompanyName>\n    <TaxAccountingBasis>I</TaxAccountingBasis>", 1)
		}},
		{"empty-optional-element", func(s string) string {
			return strings.Replace(s, "<CompanyAddress>", "<BusinessName></BusinessName>\n    <CompanyAddress>", 1)
		}},
		{"duplicate-element", func(s string) string {
			return strings.Replace(s, "<CompanyName>Empresa Exemplo, Lda.</CompanyName>", "<CompanyName>Empresa Exemplo, Lda.</CompanyName><CompanyName>Other</CompanyName>", 1)
		}},
		{"missing-SelfBillingIndicator", func(s string) string {
			return strings.Replace(s, "<SelfBillingIndicator>0</SelfBillingIndicator>\n    </Customer>", "</Customer>", 1)
		}},
		{"missing-SpecialRegimes", func(s string) string {
			i := strings.Index(s, "<SpecialRegimes>")
			j := strings.Index(s, "</SpecialRegimes>")
			return s[:i] + s[j+len("</SpecialRegimes>"):]
		}},
		{"missing-LineNumber", func(s string) string {
			return strings.Replace(s, "<LineNumber>1</LineNumber>", "", 1)
		}},
		{"missing-SoftwareCertificateNumber", func(s string) string {
			return strings.Replace(s, "<SoftwareCertificateNumber>1234</SoftwareCertificateNumber>", "", 1)
		}},
		{"trailing-garbage", func(s string) string { return s + "<garbage/>" }},
		{"TaxonomyCode-zero", func(s string) string {
			return strings.Replace(s, "<GroupingCategory>GR</GroupingCategory>", "<GroupingCategory>GR</GroupingCategory><TaxonomyCode>0</TaxonomyCode>", 1)
		}},
		{"foreign-namespace-child", func(s string) string {
			return strings.Replace(s, "<CompanyName>Empresa Exemplo, Lda.</CompanyName>", `<x:CompanyName xmlns:x="urn:evil">Empresa Exemplo, Lda.</x:CompanyName>`, 1)
		}},
		{"doctype-entity", func(s string) string {
			return strings.Replace(s, "<AuditFile", `<!DOCTYPE AuditFile [<!ENTITY x "y">]><AuditFile`, 1)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mut(xmlStr)
			af, err := saft.Read(strings.NewReader(mutated))
			if err != nil {
				return // rejected at Read
			}
			if err := af.Check(); err == nil {
				t.Fatalf("Read+Check unexpectedly accepted %s", tc.name)
			}
		})
	}
}

func TestCharsetsStrict(t *testing.T) {
	var base bytes.Buffer
	if err := saft.Write(&base, sampleIntegratedAuditFile(t, nil)); err != nil {
		t.Fatal(err)
	}
	// ISO-8859-15 euro sign (0xA4).
	iso15 := strings.Replace(base.String(), `encoding="UTF-8"`, `encoding="ISO-8859-15"`, 1)
	iso15 = strings.Replace(iso15, "Consultoria", "Consultoria \xa4", 1)
	af, err := saft.Read(strings.NewReader(iso15))
	if err != nil {
		t.Fatalf("ISO-8859-15 Read: %v", err)
	}
	if !strings.Contains(af.MasterFiles.Products[0].ProductDescription, "€") {
		t.Fatalf("ISO-8859-15 0xA4 did not decode to €: %q", af.MasterFiles.Products[0].ProductDescription)
	}

	// Pure ISO-8859-1 must NOT map 0x80 to € (that's Windows-1252).
	iso1 := strings.Replace(base.String(), `encoding="UTF-8"`, `encoding="ISO-8859-1"`, 1)
	iso1 = strings.Replace(iso1, "Consultoria", "Consultoria \xe7", 1)
	af1, err := saft.Read(strings.NewReader(iso1))
	if err != nil {
		t.Fatalf("ISO-8859-1 Read: %v", err)
	}
	if !strings.Contains(af1.MasterFiles.Products[0].ProductDescription, "ç") {
		t.Fatalf("ISO-8859-1 0xE7 did not decode to ç: %q", af1.MasterFiles.Products[0].ProductDescription)
	}

	// Windows-1252 undefined byte 0x81 must be rejected.
	cp1252Bad := strings.Replace(base.String(), `encoding="UTF-8"`, `encoding="Windows-1252"`, 1)
	cp1252Bad = strings.Replace(cp1252Bad, "Exemplo", "Ex\x81mplo", 1)
	if _, err := saft.Read(strings.NewReader(cp1252Bad)); err == nil {
		t.Fatal("expected Windows-1252 undefined byte 0x81 to fail Read")
	}
}

func TestHashChainsAdversarialAndAnchors(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	// 2048-bit key must be rejected by SignHash (XSD Hash maxLength=172).
	priv2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saft.SignHash("2026-03-01", "2026-03-01T10:00:00", "FT A/1", "10.00", "", priv2048); err == nil {
		t.Fatal("expected SignHash to reject 2048-bit key")
	}

	h1, err := saft.SignHash("2026-03-01", "2026-03-01T10:00:00", "F/T A/1", "123.00", "", priv)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := saft.SignHash("2026-03-02", "2026-03-02T10:00:00", "F/T A/2", "50.00", h1, priv)
	if err != nil {
		t.Fatal(err)
	}
	h3, err := saft.SignHash("2026-04-01", "2026-04-01T10:00:00", "F/T A/3", "10.00", h2, priv)
	if err != nil {
		t.Fatal(err)
	}
	hb1, err := saft.SignHash("2026-03-01", "2026-03-01T11:00:00", "F/T B/1", "25.00", "", priv)
	if err != nil {
		t.Fatal(err)
	}

	// Out-of-order docs + GrossTotal="123.0" normalization + distinct series with '/' in doc type.
	af := sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.MovementOfGoods = nil
	af.SourceDocuments.WorkingDocuments = nil
	tmpl := af.SourceDocuments.SalesInvoices.Invoices[0]
	inv1 := tmpl
	inv1.InvoiceNo, inv1.InvoiceDate, inv1.SystemEntryDate, inv1.DocumentTotals.GrossTotal, inv1.Hash = "F/T A/1", "2026-03-01", "2026-03-01T10:00:00", "123.0", h1
	inv2 := tmpl
	inv2.InvoiceNo, inv2.InvoiceDate, inv2.SystemEntryDate, inv2.DocumentTotals.GrossTotal, inv2.Hash = "F/T A/2", "2026-03-02", "2026-03-02T10:00:00", "50.00", h2
	invB1 := tmpl
	invB1.InvoiceNo, invB1.InvoiceDate, invB1.SystemEntryDate, invB1.DocumentTotals.GrossTotal, invB1.Hash = "F/T B/1", "2026-03-01", "2026-03-01T11:00:00", "25.00", hb1
	af.SourceDocuments.SalesInvoices.Invoices = []saft.Invoice{inv2, invB1, inv1}

	res := saft.VerifyHashes(af, &priv.PublicKey)
	if !res.Valid || res.Checked != 3 {
		t.Fatalf("out-of-order + normalized GrossTotal failed: %+v", res)
	}

	// Monthly/multiannual anchor verification via VerifyHashesWithOptions.
	inv3 := tmpl
	inv3.InvoiceNo, inv3.InvoiceDate, inv3.SystemEntryDate, inv3.DocumentTotals.GrossTotal, inv3.Hash = "F/T A/3", "2026-04-01", "2026-04-01T10:00:00", "10.00", h3
	af.SourceDocuments.SalesInvoices.Invoices = []saft.Invoice{inv3}
	if r := saft.VerifyHashes(af, &priv.PublicKey); r.Valid {
		t.Fatal("expected April slice without anchor hash to fail")
	}
	res = saft.VerifyHashesWithOptions(af, &priv.PublicKey, saft.VerifyHashesOptions{
		InitialHashes: map[string]string{"F/T A": h2},
	})
	if !res.Valid || res.Checked != 1 {
		t.Fatalf("anchored monthly slice failed: %+v", res)
	}

	// Forged Hash="0" on last doc in certified software must fail.
	inv2Tampered := inv2
	inv2Tampered.Hash = "0"
	af.SourceDocuments.SalesInvoices.Invoices = []saft.Invoice{inv1, inv2Tampered}
	if r := saft.VerifyHashes(af, &priv.PublicKey); r.Valid {
		t.Fatalf("forged Hash='0' in certified series unexpectedly passed: %+v", r)
	}
}

func TestResourceSafetyBoundedMemoryAndCPU(t *testing.T) {
	// 1) 4 MiB of empty <Invoice/> elements must terminate quickly with capped problems.
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01"><Header/><MasterFiles/><SourceDocuments><SalesInvoices>`)
	for b.Len() < (4<<20)-100 {
		b.WriteString("<Invoice/>")
	}
	b.WriteString(`</SalesInvoices></SourceDocuments></AuditFile>`)

	start := time.Now()
	af, err := saft.Read(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	err = af.Check()
	if err == nil {
		t.Fatal("expected problems on empty invoices")
	}
	ps, ok := err.(saft.Problems)
	if !ok || len(ps) > saft.MaxProblems+1 {
		t.Fatalf("expected capped Problems (<=%d), got %T len=%d", saft.MaxProblems+1, err, len(ps))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("4 MiB malformed XML took too long: %v", time.Since(start))
	}

	// 2) Scientific-notation DoS "1e1000000" in Summarize must finish instantaneously.
	af2 := sampleIntegratedAuditFile(t, nil)
	af2.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].CreditAmount = "1e1000000"
	start = time.Now()
	_ = saft.Summarize(af2)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("Summarize on 1e1000000 took too long: %v", time.Since(start))
	}
}

func TestPortariaReconciliationAndSummaryEdgeCases(t *testing.T) {
	// Summarize(nil) must not panic.
	_ = saft.Summarize(nil)

	// WorkingDocuments status F is INCLUDED in TotalCredit (Portaria 302/2016 4.3.2/4.3.3 excludes only 'A').
	af := sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.WorkingDocuments.WorkDocuments[0].DocumentStatus.WorkStatus = "F"
	if sum := saft.Summarize(af); len(sum.ReconciliationIssues) != 0 {
		t.Fatalf("WorkingDocuments status F should reconcile: %v", sum.ReconciliationIssues)
	}

	// MovementOfGoods status A: NumberOfMovementLines INCLUDES 'A', TotalQuantityIssued EXCLUDES 'A' (Portaria 4.2.1/4.2.2).
	af = sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.MovementOfGoods.StockMovements[0].DocumentStatus.MovementStatus = "A"
	af.SourceDocuments.MovementOfGoods.TotalQuantityIssued = "0.00"
	if sum := saft.Summarize(af); len(sum.ReconciliationIssues) != 0 {
		t.Fatalf("MovementOfGoods status A should reconcile: %v", sum.ReconciliationIssues)
	}

	// Economic net totals subtract credit notes; VAT rates '23' and '23.00' merge; TaxBase-only line included.
	af = sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.SalesInvoices.Invoices[2].Lines[0].Tax.TaxPercentage = "23"
	sum := saft.Summarize(af)
	if sum.SalesInvoices.TotalNet != "130.00" || sum.SalesInvoices.TotalTax != "18.40" || sum.SalesInvoices.TotalGross != "148.40" {
		t.Fatalf("unexpected economic totals: %+v", sum.SalesInvoices)
	}
	if len(sum.VATBreakdown) != 2 {
		t.Fatalf("expected 2 merged VAT rows (0.00 and 23.00), got %+v", sum.VATBreakdown)
	}

	// Immutable code tables: mutating exported slice must not affect Check().
	origLen := len(saft.InvoiceTypes)
	saft.InvoiceTypes = append(saft.InvoiceTypes, saft.Code{Code: "ZZ", Name: "Injected"})
	defer func() { saft.InvoiceTypes = saft.InvoiceTypes[:origLen] }()
	af = sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.SalesInvoices.Invoices[0].InvoiceType = "ZZ"
	if err := af.Check(); err == nil {
		t.Fatal("mutating exported saft.InvoiceTypes affected Check()")
	}
}
