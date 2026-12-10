package saft_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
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

func TestRound2HashSecurityAndIntegratedKeys(t *testing.T) {
	priv1, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}

	// 1. SourceBilling="M" with Hash="0" must fail closed (Despacho 8632/2014 §2.4.2).
	af := sampleIntegratedAuditFile(t, priv1)
	af.SourceDocuments.SalesInvoices.Invoices[2].DocumentStatus.SourceBilling = "M"
	af.SourceDocuments.SalesInvoices.Invoices[2].Hash = "0"
	if res := saft.VerifyHashes(af, &priv1.PublicKey); res.Valid || res.Skipped != 0 {
		t.Fatalf("SourceBilling=M with Hash=0 must fail closed: %+v", res)
	}

	// 2. SoftwareCertificateNumber=0 with Hash="0" must fail closed unless AllowUncertified is explicitly true.
	af0 := sampleIntegratedAuditFile(t, nil)
	af0.Header.SoftwareCertificateNumber = 0
	if res := saft.VerifyHashes(af0, &priv1.PublicKey); res.Valid || res.Skipped != 0 {
		t.Fatalf("SoftwareCertificateNumber=0 must not silently bypass verification: %+v", res)
	}
	if res := saft.VerifyHashesWithOptions(af0, &priv1.PublicKey, saft.VerifyHashesOptions{AllowUncertified: true}); !res.Valid || res.Skipped != 5 {
		t.Fatalf("explicit AllowUncertified=true should skip 5 docs, got %+v", res)
	}

	// 3. SourceBilling="I" integrated doc signed by originating vendor priv2:
	//    fails with only priv1, passes when priv2 is provided in AdditionalKeys.
	afI := sampleIntegratedAuditFile(t, priv1)
	hForeign, err := saft.SignHash("2026-03-16", "2026-03-16T09:00:00", "NC A2026/1", "24.60", "", priv2)
	if err != nil {
		t.Fatal(err)
	}
	afI.SourceDocuments.SalesInvoices.Invoices[2].DocumentStatus.SourceBilling = "I"
	afI.SourceDocuments.SalesInvoices.Invoices[2].HashControl = "9999.1"
	afI.SourceDocuments.SalesInvoices.Invoices[2].Hash = hForeign
	if res := saft.VerifyHashes(afI, &priv1.PublicKey); res.Valid || len(res.Problems) != 1 || !strings.Contains(res.Problems[0].Message, "SourceBilling='I'") {
		t.Fatalf("expected explicit SourceBilling='I' unverified failure, got %+v", res)
	}
	if res := saft.VerifyHashesWithOptions(afI, &priv1.PublicKey, saft.VerifyHashesOptions{
		AdditionalKeys: []*rsa.PublicKey{&priv2.PublicKey},
	}); !res.Valid || res.Checked != 5 {
		t.Fatalf("expected SourceBilling='I' to verify with AdditionalKeys, got %+v", res)
	}

	// 4. VerifyHashes fails closed on nil, absent SourceDocuments, empty SourceDocuments, truncated XML, and structural errors.
	if res := saft.VerifyHashes(nil, &priv1.PublicKey); res.Valid {
		t.Fatalf("nil AuditFile must fail closed: %+v", res)
	}
	afNoSD := sampleIntegratedAuditFile(t, priv1)
	afNoSD.SourceDocuments = nil
	if res := saft.VerifyHashes(afNoSD, &priv1.PublicKey); res.Valid {
		t.Fatalf("nil SourceDocuments must fail closed: %+v", res)
	}
	afEmptySD := sampleIntegratedAuditFile(t, priv1)
	afEmptySD.SourceDocuments = &saft.SourceDocuments{}
	if res := saft.VerifyHashes(afEmptySD, &priv1.PublicKey); res.Valid {
		t.Fatalf("empty SourceDocuments (0 signable docs) must fail closed: %+v", res)
	}

	var buf bytes.Buffer
	if err := saft.Write(&buf, sampleIntegratedAuditFile(t, priv1)); err != nil {
		t.Fatal(err)
	}
	renamed := strings.Replace(buf.String(), "<SourceDocuments>", "<SourceDocumentsX>", 1)
	renamed = strings.Replace(renamed, "</SourceDocuments>", "</SourceDocumentsX>", 1)
	afRen, err := saft.Read(strings.NewReader(renamed))
	if err != nil {
		t.Fatal(err)
	}
	if res := saft.VerifyHashes(afRen, &priv1.PublicKey); res.Valid {
		t.Fatalf("structurally broken <SourceDocumentsX> must fail VerifyHashes: %+v", res)
	}
	if sum := saft.Summarize(afRen); len(sum.ReconciliationIssues) == 0 {
		t.Fatalf("structurally broken <SourceDocumentsX> must warn in Summarize: %+v", sum)
	}

	saturated := strings.Replace(buf.String(), "</MasterFiles>", strings.Repeat("<Bogus/>", 1005)+"</MasterFiles>", 1)
	afSat, err := saft.Read(strings.NewReader(saturated))
	if err != nil {
		t.Fatal(err)
	}
	if res := saft.VerifyHashes(afSat, &priv1.PublicKey); res.Valid {
		t.Fatalf("saturated XML must fail VerifyHashes: %+v", res)
	}
	if sum := saft.Summarize(afSat); len(sum.ReconciliationIssues) == 0 {
		t.Fatalf("saturated XML must warn in Summarize: %+v", sum)
	}

	// 5. Sub-cent GrossTotal ("123.004") must not falsely verify against a signature over "123.00".
	afSub := sampleIntegratedAuditFile(t, priv1)
	afSub.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.GrossTotal = "123.004"
	if res := saft.VerifyHashes(afSub, &priv1.PublicKey); res.Valid {
		t.Fatalf("sub-cent GrossTotal 123.004 unexpectedly verified against 123.00 signature: %+v", res)
	}
	afExact := sampleIntegratedAuditFile(t, priv1)
	afExact.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.GrossTotal = "123.000"
	if res := saft.VerifyHashes(afExact, &priv1.PublicKey); !res.Valid {
		t.Fatalf("exact 2-decimal GrossTotal 123.000 should verify: %+v", res)
	}
}

func TestRound2QuadraticCPUDoSAndCancellation(t *testing.T) {
	// 1. Deeply nested long-name unknown elements + <a/> flood must run in linear time and never echo unknown tag names.
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01"><Header>`)
	secretTag := "SECRET_TAG_" + strings.Repeat("Z", 180)
	for i := 0; i < 20; i++ {
		b.WriteString("<" + secretTag + ">")
	}
	for b.Len() < (2<<20)-5000 {
		b.WriteString("<a/>")
	}
	for i := 0; i < 20; i++ {
		b.WriteString("</" + secretTag + ">")
	}
	b.WriteString(`</Header><MasterFiles/></AuditFile>`)

	start := time.Now()
	af, err := saft.Read(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatalf("Read longpath: %v", err)
	}
	checkErr := af.Check()
	if checkErr == nil {
		t.Fatal("expected problems on unknown nested elements")
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("2 MiB nested unknown elements took too long: %v", time.Since(start))
	}
	if strings.Contains(checkErr.Error(), "SECRET_TAG_") {
		t.Fatalf("unknown element name leaked into error: %s", checkErr.Error())
	}

	// 2. Oversized digit sequence in InvoiceNo must not cause quadratic big.Int CPU or huge error echo.
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	afBig := sampleIntegratedAuditFile(t, priv)
	afBig.SourceDocuments.SalesInvoices.Invoices[0].InvoiceNo = "FT A/" + strings.Repeat("9", 1<<20)
	start = time.Now()
	res := saft.VerifyHashes(afBig, &priv.PublicKey)
	if time.Since(start) > 10*time.Second {
		t.Fatalf("1 MiB digit InvoiceNo took too long: %v", time.Since(start))
	}
	if res.Valid || len(res.Problems) == 0 {
		t.Fatalf("expected hash verification failure on tampered InvoiceNo, got %+v", res)
	}
	for _, p := range res.Problems {
		if len(p.Field) > 100 {
			t.Fatalf("VerifyHashes echoed oversized InvoiceNo in Problem.Field (len=%d)", len(p.Field))
		}
	}

	// 3. Context cancellation honored by ReadLimitContext and VerifyHashesContext.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := saft.ReadLimitContext(ctx, bytes.NewReader(b.Bytes()), saft.DefaultMaxReadBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ReadLimitContext, got %v", err)
	}
	hRes := saft.VerifyHashesContext(ctx, sampleIntegratedAuditFile(t, priv), &priv.PublicKey, saft.VerifyHashesOptions{})
	if hRes.Valid {
		t.Fatalf("expected canceled VerifyHashesContext to return Valid=false, got %+v", hRes)
	}
}

func TestRound2XSDResidualGapsAndLexicalForms(t *testing.T) {
	var base bytes.Buffer
	if err := saft.Write(&base, sampleIntegratedAuditFile(t, nil)); err != nil {
		t.Fatal(err)
	}
	xmlStr := base.String()

	// Valid forms that MUST be accepted: xsi:schemaLocation, padded date & dateTime.
	validCases := []struct {
		name string
		xml  string
	}{
		{"xsi:schemaLocation", strings.Replace(xmlStr,
			`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01">`,
			`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:OECD:StandardAuditFile-Tax:PT_1.04_01 saftpt1.04_01.xsd">`, 1)},
		{"padded-date-and-datetime", strings.Replace(
			strings.Replace(xmlStr, "<InvoiceDate>2026-03-10</InvoiceDate>", "<InvoiceDate> 2026-03-10 </InvoiceDate>", 1),
			"<SystemEntryDate>2026-03-10T10:00:00</SystemEntryDate>", "<SystemEntryDate> 2026-03-10T10:00:00 </SystemEntryDate>", 1)},
	}
	for _, tc := range validCases {
		t.Run("valid-"+tc.name, func(t *testing.T) {
			af, err := saft.Read(strings.NewReader(tc.xml))
			if err != nil {
				t.Fatalf("Read failed: %v", err)
			}
			if err := af.Check(); err != nil {
				t.Fatalf("Check failed: %v", err)
			}
		})
	}

	// Invalid forms that MUST be rejected.
	invalidCases := []struct {
		name string
		xml  string
	}{
		{"undeclared-attr", strings.Replace(xmlStr, "<Header>", `<Header foo="bar">`, 1)},
		{"xsi-nil", strings.Replace(
			strings.Replace(xmlStr, `<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01">`, `<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`, 1),
			"<Period>3</Period>", `<Period xsi:nil="true"/>`, 1)},
		{"element-only-text", strings.Replace(xmlStr, "<Header>", "<Header>stray", 1)},
		{"period-00", strings.Replace(xmlStr, "<Period>3</Period>", "<Period>00</Period>", 1)},
		{"period-plus0", strings.Replace(xmlStr, "<Period>3</Period>", "<Period>+0</Period>", 1)},
		{"period-minus0", strings.Replace(xmlStr, "<Period>3</Period>", "<Period>-0</Period>", 1)},
		{"taxonomycode-00", strings.Replace(xmlStr, "<GroupingCategory>GR</GroupingCategory>", "<GroupingCategory>GR</GroupingCategory><TaxonomyCode>00</TaxonomyCode>", 1)},
		{"taxonomycode-plus0", strings.Replace(xmlStr, "<GroupingCategory>GR</GroupingCategory>", "<GroupingCategory>GR</GroupingCategory><TaxonomyCode>+0</TaxonomyCode>", 1)},
		{"shipto-location-after-address", strings.Replace(xmlStr, "</CustomerID>", "</CustomerID><ShipTo><Address><AddressDetail>Rua 1</AddressDetail><City>Lisboa</City><PostalCode>1000-001</PostalCode><Country>PT</Country></Address><LocationID>L1</LocationID></ShipTo>", 1)},
		{"shipto-warehouse-after-address", strings.Replace(xmlStr, "</CustomerID>", "</CustomerID><ShipTo><Address><AddressDetail>Rua 1</AddressDetail><City>Lisboa</City><PostalCode>1000-001</PostalCode><Country>PT</Country></Address><WarehouseID>W1</WarehouseID></ShipTo>", 1)},
	}
	for _, tc := range invalidCases {
		t.Run("invalid-"+tc.name, func(t *testing.T) {
			af, err := saft.Read(strings.NewReader(tc.xml))
			if err != nil {
				return
			}
			if err := af.Check(); err == nil {
				t.Fatalf("Read+Check unexpectedly accepted %s", tc.name)
			}
		})
	}

	// Unsupported charset reports a clear encoding error.
	badEnc := strings.Replace(xmlStr, `encoding="UTF-8"`, `encoding="Shift_JIS"`, 1)
	if _, err := saft.Read(strings.NewReader(badEnc)); err == nil || !strings.Contains(err.Error(), "unsupported XML character encoding") {
		t.Fatalf("expected clear unsupported encoding error, got %v", err)
	}
}

func TestRound2PerDocumentLineReconciliationAndTaxBase(t *testing.T) {
	// R12: Declared NetTotal=999, Tax=1, Gross=1000 against line CreditAmount=100 (23% VAT) must flag NetTotal & TaxPayable.
	af := sampleIntegratedAuditFile(t, nil)
	af.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals = saft.InvoiceTotals{
		NetTotal: "999.00", TaxPayable: "1.00", GrossTotal: "1000.00",
	}
	sum := saft.Summarize(af)
	var sawNet, sawTax bool
	for _, p := range sum.ReconciliationIssues {
		if strings.HasSuffix(p.Field, "DocumentTotals.NetTotal") {
			sawNet = true
		}
		if strings.HasSuffix(p.Field, "DocumentTotals.TaxPayable") {
			sawTax = true
		}
	}
	if !sawNet || !sawTax {
		t.Fatalf("expected both NetTotal and TaxPayable line reconciliation issues, got %+v", sum.ReconciliationIssues)
	}

	// R14: Correct NetTotal=100, wrong TaxPayable=99 (Gross=199) on 23% line must flag TaxPayable.
	af2 := sampleIntegratedAuditFile(t, nil)
	af2.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals = saft.InvoiceTotals{
		NetTotal: "100.00", TaxPayable: "99.00", GrossTotal: "199.00",
	}
	sum2 := saft.Summarize(af2)
	if len(sum2.ReconciliationIssues) == 0 || !strings.Contains(sum2.ReconciliationIssues[0].Field, "TaxPayable") {
		t.Fatalf("expected TaxPayable line reconciliation issue, got %+v", sum2.ReconciliationIssues)
	}

	// TaxBase unit taxable value (Portaria 302/2016 4.1.4.19.8): Quantity=2 * TaxBase=50.00 = 100.00 taxable base -> Tax=23.00, Net=0.00, Gross=23.00.
	afTB := sampleIntegratedAuditFile(t, nil)
	afTB.SourceDocuments.SalesInvoices.Invoices = afTB.SourceDocuments.SalesInvoices.Invoices[:1]
	afTB.SourceDocuments.SalesInvoices.NumberOfEntries = 1
	afTB.SourceDocuments.SalesInvoices.TotalDebit = "0.00"
	afTB.SourceDocuments.SalesInvoices.TotalCredit = "0.00"
	inv := &afTB.SourceDocuments.SalesInvoices.Invoices[0]
	inv.Lines[0].Quantity = "2"
	inv.Lines[0].UnitPrice = "0.00"
	inv.Lines[0].TaxBase = "50.00"
	inv.Lines[0].CreditAmount = "0.00"
	inv.DocumentTotals = saft.InvoiceTotals{NetTotal: "0.00", TaxPayable: "23.00", GrossTotal: "23.00"}
	if err := afTB.Check(); err != nil {
		t.Fatalf("valid TaxBase file failed Check: %v", err)
	}
	sumTB := saft.Summarize(afTB)
	if len(sumTB.ReconciliationIssues) != 0 {
		t.Fatalf("valid TaxBase file had unexpected reconciliation issues: %+v", sumTB.ReconciliationIssues)
	}
	if len(sumTB.VATBreakdown) != 1 || sumTB.VATBreakdown[0].CreditBase != "100.00" {
		t.Fatalf("expected Quantity*TaxBase = 100.00 in VATBreakdown, got %+v", sumTB.VATBreakdown)
	}
}

func TestRound3Hardening(t *testing.T) {
	priv1, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	priv2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// N1: AdditionalKeys capped at MaxAdditionalKeys (32) and rejects non-1024-bit keys.
	af := sampleIntegratedAuditFile(t, priv1)
	tooMany := make([]*rsa.PublicKey, saft.MaxAdditionalKeys+1)
	for i := range tooMany {
		tooMany[i] = &priv1.PublicKey
	}
	if res := saft.VerifyHashesWithOptions(af, &priv1.PublicKey, saft.VerifyHashesOptions{AdditionalKeys: tooMany}); res.Valid {
		t.Fatalf("expected >MaxAdditionalKeys to fail closed: %+v", res)
	}
	if res := saft.VerifyHashesWithOptions(af, &priv1.PublicKey, saft.VerifyHashesOptions{AdditionalKeys: []*rsa.PublicKey{&priv2048.PublicKey}}); res.Valid {
		t.Fatalf("expected 2048-bit AdditionalKey to fail closed: %+v", res)
	}

	// S1: Nesting depth limit (32) still applies INSIDE unknown subtrees.
	var deep bytes.Buffer
	deep.WriteString(`<?xml version="1.0" encoding="UTF-8"?><AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01"><Header><Bogus>`)
	for i := 0; i < 40; i++ {
		deep.WriteString("<a>")
	}
	for i := 0; i < 40; i++ {
		deep.WriteString("</a>")
	}
	deep.WriteString(`</Bogus></Header><MasterFiles/></AuditFile>`)
	if _, err := saft.Read(bytes.NewReader(deep.Bytes())); err == nil || !strings.Contains(err.Error(), "nesting depth") {
		t.Fatalf("expected nesting depth error inside unknown subtree, got %v", err)
	}

	// S4a: Tiny SettlementAmount (0.01) must NOT disable NetTotal/TaxPayable reconciliation.
	afS := sampleIntegratedAuditFile(t, nil)
	afS.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals = saft.InvoiceTotals{
		NetTotal: "999.00", TaxPayable: "1.00", GrossTotal: "1000.00",
		Settlements: []saft.Settlement{{SettlementAmount: "0.01"}},
	}
	if sum := saft.Summarize(afS); len(sum.ReconciliationIssues) < 2 {
		t.Fatalf("tiny 0.01 settlement bypassed NetTotal/TaxPayable reconciliation: %+v", sum.ReconciliationIssues)
	}
	// Genuine 10.00 settlement discount reducing NetTotal from 100 to 90 reconciles cleanly.
	afGenuine := sampleIntegratedAuditFile(t, nil)
	afGenuine.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals = saft.InvoiceTotals{
		NetTotal: "90.00", TaxPayable: "20.70", GrossTotal: "110.70",
		Settlements: []saft.Settlement{{SettlementAmount: "10.00"}},
	}
	if sum := saft.Summarize(afGenuine); len(sum.ReconciliationIssues) != 0 {
		t.Fatalf("genuine 10.00 settlement failed reconciliation: %+v", sum.ReconciliationIssues)
	}

	// S4b: MovementOfGoods document totals reconciled against lines when lines carry amounts.
	afMG := sampleIntegratedAuditFile(t, nil)
	afMG.SourceDocuments.MovementOfGoods.StockMovements[0].DocumentTotals = saft.DocumentTotals{
		NetTotal: "999.00", TaxPayable: "1.00", GrossTotal: "1000.00",
	}
	if sum := saft.Summarize(afMG); len(sum.ReconciliationIssues) == 0 {
		t.Fatal("expected MovementOfGoods per-document line reconciliation failure")
	}

	// Nits: NBSP rejected after </AuditFile> and in element-only containers; padded Header dates accepted.
	var base bytes.Buffer
	if err := saft.Write(&base, sampleIntegratedAuditFile(t, nil)); err != nil {
		t.Fatal(err)
	}
	xmlStr := base.String()
	afNBSP, err := saft.Read(strings.NewReader(xmlStr + "\u00a0"))
	if err == nil && afNBSP.Check() == nil {
		t.Fatal("trailing Unicode NBSP after </AuditFile> was unexpectedly accepted")
	}
	afNBSP2, err := saft.Read(strings.NewReader(strings.Replace(xmlStr, "<Header>", "<Header>\u00a0", 1)))
	if err == nil && afNBSP2.Check() == nil {
		t.Fatal("Unicode NBSP inside element-only container was unexpectedly accepted")
	}
	paddedHdr := strings.Replace(xmlStr, "<StartDate>2026-03-01</StartDate>", "<StartDate> 2026-03-01 </StartDate>", 1)
	paddedHdr = strings.Replace(paddedHdr, "<EndDate>2026-03-31</EndDate>", "<EndDate> 2026-03-31 </EndDate>", 1)
	paddedHdr = strings.Replace(paddedHdr, "<DateCreated>2026-04-02</DateCreated>", "<DateCreated> 2026-04-02 </DateCreated>", 1)
	afPad, err := saft.Read(strings.NewReader(paddedHdr))
	if err != nil {
		t.Fatalf("Read padded header dates: %v", err)
	}
	if err := afPad.Check(); err != nil {
		t.Fatalf("Check padded header dates: %v", err)
	}

	// R4 nit: NBSP-padded TaxonomyCode=0 on GR account must be rejected (matches libxml2 & XSD 1.1).
	nbspTax := strings.Replace(xmlStr, "<GroupingCategory>GR</GroupingCategory>", "<GroupingCategory>GR</GroupingCategory><TaxonomyCode>&#160;0&#160;</TaxonomyCode>", 1)
	afNBSPTax, err := saft.Read(strings.NewReader(nbspTax))
	if err == nil && afNBSPTax.Check() == nil {
		t.Fatal("NBSP-padded TaxonomyCode=0 on GR account was unexpectedly accepted")
	}

	// Settlement discount lowers NetTotal, never inflates NetTotal above line sum.
	afInflated := sampleIntegratedAuditFile(t, nil)
	afInflated.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals = saft.InvoiceTotals{
		NetTotal: "110.00", TaxPayable: "23.00", GrossTotal: "133.00",
		Settlements: []saft.Settlement{{SettlementAmount: "10.00"}},
	}
	if sum := saft.Summarize(afInflated); len(sum.ReconciliationIssues) == 0 {
		t.Fatal("settlement allowance unexpectedly allowed NetTotal above line sum")
	}
}
