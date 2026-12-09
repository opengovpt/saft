package saft_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/opengovpt/saft"
)

func sampleIntegratedAuditFile(t *testing.T, priv *rsa.PrivateKey) *saft.AuditFile {
	t.Helper()

	sign := func(date, sysDate, docNo, gross, prev string) string {
		if priv == nil {
			return "0"
		}
		h, err := saft.SignHash(date, sysDate, docNo, gross, prev, priv)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	h1 := sign("2026-03-10", "2026-03-10T10:00:00", "FT A2026/1", "123.00", "")
	h2 := sign("2026-03-15", "2026-03-15T11:30:00", "FT A2026/2", "50.00", h1)
	hNC := sign("2026-03-16", "2026-03-16T09:00:00", "NC A2026/1", "24.60", "")
	hGR := sign("2026-03-10", "2026-03-10T08:00:00", "GR A2026/1", "123.00", "")
	hOR := sign("2026-03-05", "2026-03-05T14:00:00", "OR A2026/1", "123.00", "")

	return &saft.AuditFile{
		Header: saft.Header{
			AuditFileVersion:      saft.Version,
			CompanyID:             "599999993",
			TaxRegistrationNumber: "599999993",
			TaxAccountingBasis:    "I",
			CompanyName:           "Empresa Exemplo, Lda.",
			CompanyAddress: saft.Address{
				AddressDetail: "Rua da Liberdade 10",
				City:          "Lisboa",
				PostalCode:    "1250-096",
				Country:       "PT",
			},
			FiscalYear:                2026,
			StartDate:                 "2026-03-01",
			EndDate:                   "2026-03-31",
			CurrencyCode:              saft.CurrencyEUR,
			DateCreated:               "2026-04-02",
			TaxEntity:                 "Global",
			ProductCompanyTaxID:       "599999993",
			SoftwareCertificateNumber: 1234,
			ProductID:                 "OpenGovSAFT/OpenGovPT",
			ProductVersion:            "0.1.0",
		},
		MasterFiles: saft.MasterFiles{
			GeneralLedgerAccounts: &saft.GeneralLedgerAccounts{
				TaxonomyReference: "S",
				Accounts: []saft.Account{
					{
						AccountID: "21", AccountDescription: "Clientes",
						OpeningDebitBalance: "0.00", OpeningCreditBalance: "0.00",
						ClosingDebitBalance: "123.00", ClosingCreditBalance: "0.00",
						GroupingCategory: "GR",
					},
					{
						AccountID: "2111", AccountDescription: "Clientes gerais",
						OpeningDebitBalance: "0.00", OpeningCreditBalance: "0.00",
						ClosingDebitBalance: "123.00", ClosingCreditBalance: "0.00",
						GroupingCategory: "GM", GroupingCode: "21", TaxonomyCode: 24,
					},
					{
						AccountID: "72", AccountDescription: "Prestações de serviços",
						OpeningDebitBalance: "0.00", OpeningCreditBalance: "0.00",
						ClosingDebitBalance: "0.00", ClosingCreditBalance: "100.00",
						GroupingCategory: "GR",
					},
					{
						AccountID: "7211", AccountDescription: "Serviços mercado nacional",
						OpeningDebitBalance: "0.00", OpeningCreditBalance: "0.00",
						ClosingDebitBalance: "0.00", ClosingCreditBalance: "100.00",
						GroupingCategory: "GM", GroupingCode: "72", TaxonomyCode: 511,
					},
				},
			},
			Customers: []saft.Customer{
				{
					CustomerID: "C001", AccountID: "2111", CustomerTaxID: saft.ConsumidorFinal,
					CompanyName: "Consumidor Final",
					BillingAddress: saft.Address{
						AddressDetail: "Desconhecido", City: "Lisboa", PostalCode: "1000-001", Country: "PT",
					},
					SelfBillingIndicator: 0,
				},
			},
			Suppliers: []saft.Supplier{
				{
					SupplierID: "F001", AccountID: "Desconhecido", SupplierTaxID: "501442600",
					CompanyName: "Fornecedor Exemplo, S.A.",
					BillingAddress: saft.Address{
						AddressDetail: "Av. da Boavista 100", City: "Porto", PostalCode: "4100-112", Country: "PT",
					},
					SelfBillingIndicator: 0,
				},
			},
			Products: []saft.Product{
				{
					ProductType: "S", ProductCode: "SERV01", ProductDescription: "Consultoria técnica",
					ProductNumberCode: "SERV01",
				},
				{
					ProductType: "S", ProductCode: "FORM01", ProductDescription: "Formação profissional isenta",
					ProductNumberCode: "FORM01",
				},
			},
			TaxTable: &saft.TaxTable{
				Entries: []saft.TaxTableEntry{
					{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", Description: "IVA taxa normal", TaxPercentage: "23.00"},
					{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "ISE", Description: "IVA isento", TaxPercentage: "0.00"},
				},
			},
		},
		GeneralLedgerEntries: &saft.GeneralLedgerEntries{
			NumberOfEntries: 1,
			TotalDebit:      "100.00",
			TotalCredit:     "100.00",
			Journals: []saft.Journal{
				{
					JournalID: "VEN", Description: "Diário de vendas",
					Transactions: []saft.Transaction{
						{
							TransactionID: "2026-03-10 VEN 1", Period: 3, TransactionDate: "2026-03-10",
							SourceID: "admin", Description: "Fatura FT A2026/1", DocArchivalNumber: "1",
							TransactionType: "N", GLPostingDate: "2026-03-10", CustomerID: "C001",
							Lines: saft.TransactionLines{
								DebitLines: []saft.DebitLine{{
									RecordID: "1", AccountID: "2111", SourceDocumentID: "FT A2026/1",
									SystemEntryDate: "2026-03-10T10:00:00", Description: "Cliente", DebitAmount: "100.00",
								}},
								CreditLines: []saft.CreditLine{{
									RecordID: "2", AccountID: "7211", SourceDocumentID: "FT A2026/1",
									SystemEntryDate: "2026-03-10T10:00:00", Description: "Serviço", CreditAmount: "100.00",
								}},
							},
						},
					},
				},
			},
		},
		SourceDocuments: &saft.SourceDocuments{
			SalesInvoices: &saft.SalesInvoices{
				NumberOfEntries: 3,
				TotalDebit:      "20.00",
				TotalCredit:     "150.00",
				Invoices: []saft.Invoice{
					{
						InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1",
						DocumentStatus: saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-10T10:00:00", SourceID: "admin", SourceBilling: "P"},
						Hash:           h1, HashControl: "1", Period: 3, InvoiceDate: "2026-03-10", InvoiceType: "FT",
						SpecialRegimes: saft.SpecialRegimes{}, SourceID: "admin", SystemEntryDate: "2026-03-10T10:00:00",
						CustomerID: "C001",
						Lines: []saft.InvoiceLine{{
							LineNumber: 1, ProductCode: "SERV01", ProductDescription: "Consultoria técnica",
							Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "100.00", TaxPointDate: "2026-03-10",
							Description: "Consultoria", CreditAmount: "100.00",
							Tax: saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
						}},
						DocumentTotals: saft.InvoiceTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
					},
					{
						InvoiceNo: "FT A2026/2", ATCUD: "JJJ12345-2",
						DocumentStatus: saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-15T11:30:00", SourceID: "admin", SourceBilling: "P"},
						Hash:           h2, HashControl: "1", Period: 3, InvoiceDate: "2026-03-15", InvoiceType: "FT",
						SpecialRegimes: saft.SpecialRegimes{}, SourceID: "admin", SystemEntryDate: "2026-03-15T11:30:00",
						CustomerID: "C001",
						Lines: []saft.InvoiceLine{{
							LineNumber: 1, ProductCode: "FORM01", ProductDescription: "Formação profissional isenta",
							Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "50.00", TaxPointDate: "2026-03-15",
							Description: "Formação", CreditAmount: "50.00",
							Tax:                saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "ISE", TaxPercentage: "0.00"},
							TaxExemptionReason: "Isento artigo 9.º do CIVA",
							TaxExemptionCode:   "M07",
						}},
						DocumentTotals: saft.InvoiceTotals{TaxPayable: "0.00", NetTotal: "50.00", GrossTotal: "50.00"},
					},
					{
						InvoiceNo: "NC A2026/1", ATCUD: "JJJ12346-1",
						DocumentStatus: saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-16T09:00:00", SourceID: "admin", SourceBilling: "P"},
						Hash:           hNC, HashControl: "1", Period: 3, InvoiceDate: "2026-03-16", InvoiceType: "NC",
						SpecialRegimes: saft.SpecialRegimes{}, SourceID: "admin", SystemEntryDate: "2026-03-16T09:00:00",
						CustomerID: "C001",
						Lines: []saft.InvoiceLine{{
							LineNumber: 1, ProductCode: "SERV01", ProductDescription: "Consultoria técnica",
							Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "20.00", TaxPointDate: "2026-03-16",
							References:  []saft.Reference{{Reference: "FT A2026/1", Reason: "Acerto parcial"}},
							Description: "Desconto", DebitAmount: "20.00",
							Tax: saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
						}},
						DocumentTotals: saft.InvoiceTotals{TaxPayable: "4.60", NetTotal: "20.00", GrossTotal: "24.60"},
					},
				},
			},
			MovementOfGoods: &saft.MovementOfGoods{
				NumberOfMovementLines: 1,
				TotalQuantityIssued:   "1.00",
				StockMovements: []saft.StockMovement{{
					DocumentNumber: "GR A2026/1", ATCUD: "JJJ12347-1",
					DocumentStatus: saft.MovementStatus{MovementStatus: "N", MovementStatusDate: "2026-03-10T08:00:00", SourceID: "admin", SourceBilling: "P"},
					Hash:           hGR, HashControl: "1", MovementDate: "2026-03-10", MovementType: "GR",
					SystemEntryDate: "2026-03-10T08:00:00", CustomerID: "C001", SourceID: "admin",
					MovementStartTime: "2026-03-10T08:30:00", ATDocCodeID: "AT123456789",
					Lines: []saft.MovementLine{{
						LineNumber: 1, ProductCode: "SERV01", ProductDescription: "Consultoria técnica",
						Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "100.00", Description: "Envio",
						CreditAmount: "100.00",
						Tax:          &saft.MovementTax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
					}},
					DocumentTotals: saft.DocumentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
			WorkingDocuments: &saft.WorkingDocuments{
				NumberOfEntries: 1,
				TotalDebit:      "0.00",
				TotalCredit:     "100.00",
				WorkDocuments: []saft.WorkDocument{{
					DocumentNumber: "OR A2026/1", ATCUD: "JJJ12348-1",
					DocumentStatus: saft.WorkStatus{WorkStatus: "N", WorkStatusDate: "2026-03-05T14:00:00", SourceID: "admin", SourceBilling: "P"},
					Hash:           hOR, HashControl: "1", WorkDate: "2026-03-05", WorkType: "OR",
					SourceID: "admin", SystemEntryDate: "2026-03-05T14:00:00", CustomerID: "C001",
					Lines: []saft.WorkLine{{
						LineNumber: 1, ProductCode: "SERV01", ProductDescription: "Consultoria técnica",
						Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "100.00", TaxPointDate: "2026-03-05",
						Description: "Orçamento", CreditAmount: "100.00",
						Tax: &saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
					}},
					DocumentTotals: saft.DocumentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
			Payments: &saft.Payments{
				NumberOfEntries: 1,
				TotalDebit:      "0.00",
				TotalCredit:     "100.00",
				Payments: []saft.Payment{{
					PaymentRefNo: "RC A2026/1", ATCUD: "JJJ12349-1",
					TransactionDate: "2026-03-20", PaymentType: "RC",
					DocumentStatus: saft.PaymentStatus{PaymentStatus: "N", PaymentStatusDate: "2026-03-20T15:00:00", SourceID: "admin", SourcePayment: "P"},
					PaymentMethods: []saft.PaymentMethod{{PaymentMechanism: "TB", PaymentAmount: "123.00", PaymentDate: "2026-03-20"}},
					SourceID:       "admin", SystemEntryDate: "2026-03-20T15:00:00", CustomerID: "C001",
					Lines: []saft.PaymentLine{{
						LineNumber:        1,
						SourceDocumentIDs: []saft.SourceDocumentID{{OriginatingON: "FT A2026/1", InvoiceDate: "2026-03-10"}},
						CreditAmount:      "100.00",
						Tax:               &saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
					}},
					DocumentTotals: saft.PaymentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
		},
	}
}

func TestWriteReadSummarizeAndHashChain(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	af := sampleIntegratedAuditFile(t, priv)

	var buf bytes.Buffer
	if err := saft.Write(&buf, af); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	parsed, err := saft.Read(&buf)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if err := parsed.Check(); err != nil {
		t.Fatalf("parsed.Check failed: %v", err)
	}

	// Verify RSA-SHA1 signature chain across all 5 signed documents.
	hRes := saft.VerifyHashes(parsed, &priv.PublicKey)
	if !hRes.Valid || hRes.Checked != 5 || hRes.Skipped != 0 {
		t.Fatalf("VerifyHashes = %+v, want Valid=true Checked=5", hRes)
	}

	// HashCharacters extracts positions 1, 11, 21, 31.
	h := parsed.SourceDocuments.SalesInvoices.Invoices[0].Hash
	chars := saft.HashCharacters(h)
	if len(chars) != 4 || chars[0] != h[0] || chars[1] != h[10] || chars[2] != h[20] || chars[3] != h[30] {
		t.Fatalf("HashCharacters mismatch: %q", chars)
	}
	if saft.HashCharacters("0") != "0" {
		t.Fatal("HashCharacters(0) should be 0")
	}

	// Tampering with FT A2026/1 GrossTotal breaks BOTH FT A2026/1 AND chained FT A2026/2?
	// Tampering GrossTotal breaks FT A2026/1; tampering Hash of FT A2026/1 breaks BOTH FT A2026/1 and FT A2026/2!
	parsed.SourceDocuments.SalesInvoices.Invoices[0].DocumentTotals.GrossTotal = "999.00"
	tampered := saft.VerifyHashes(parsed, &priv.PublicKey)
	if tampered.Valid || len(tampered.Problems) != 1 {
		t.Fatalf("expected 1 hash failure after GrossTotal tamper, got %+v", tampered)
	}

	// Summarize & reconciliation.
	sum := saft.Summarize(af)
	if len(sum.ReconciliationIssues) != 0 {
		t.Fatalf("unexpected reconciliation issues: %v", sum.ReconciliationIssues)
	}
	if sum.SalesInvoices == nil || sum.SalesInvoices.ComputedCredit != "150.00" || sum.SalesInvoices.ComputedDebit != "20.00" {
		t.Fatalf("unexpected SalesInvoices summary: %+v", sum.SalesInvoices)
	}
	if len(sum.VATBreakdown) != 2 {
		t.Fatalf("expected 2 VAT breakdown rows (ISE 0.00 and NOR 23.00), got %+v", sum.VATBreakdown)
	}
}

func TestReadWindows1252(t *testing.T) {
	af := sampleIntegratedAuditFile(t, nil)
	var buf bytes.Buffer
	if err := saft.Write(&buf, af); err != nil {
		t.Fatal(err)
	}
	// Replace UTF-8 declaration with Windows-1252 and encode 'ç', 'ã', 'º', '€' as single Win-1252 bytes.
	s := strings.Replace(buf.String(), `encoding="UTF-8"`, `encoding="Windows-1252"`, 1)
	s = strings.Replace(s, "<Description>Consultoria</Description>", "<Description>Serviço €</Description>", 1)
	var raw []byte
	for _, r := range s {
		switch r {
		case '€':
			raw = append(raw, 0x80)
		default:
			if r < 256 {
				raw = append(raw, byte(r))
			} else {
				t.Fatalf("unexpected non-latin1 rune %U", r)
			}
		}
	}
	parsed, err := saft.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("Read Windows-1252: %v", err)
	}
	got := parsed.SourceDocuments.SalesInvoices.Invoices[0].Lines[0].Description
	if got != "Serviço €" {
		t.Fatalf("decoded description = %q, want %q", got, "Serviço €")
	}
}

func TestCheckEnforcesXSD11AssertsAndKeyrefs(t *testing.T) {
	af := sampleIntegratedAuditFile(t, nil)
	// Break 1: GM account missing TaxonomyCode.
	af.MasterFiles.GeneralLedgerAccounts.Accounts[1].TaxonomyCode = 0
	// Break 2: GR account has GroupingCode.
	af.MasterFiles.GeneralLedgerAccounts.Accounts[0].GroupingCode = "2111"
	// Break 3: 0% VAT line missing TaxExemptionReason & TaxExemptionCode.
	af.SourceDocuments.SalesInvoices.Invoices[1].Lines[0].TaxExemptionReason = ""
	af.SourceDocuments.SalesInvoices.Invoices[1].Lines[0].TaxExemptionCode = ""
	// Break 4: Invoice references nonexistent CustomerID (keyref).
	af.SourceDocuments.SalesInvoices.Invoices[0].CustomerID = "NO_SUCH_CUSTOMER"
	// Break 5: Payment RC missing Tax on line (XSD 1.1 assert).
	af.SourceDocuments.Payments.Payments[0].Lines[0].Tax = nil

	err := af.Check()
	var ps saft.Problems
	if !errors.As(err, &ps) {
		t.Fatalf("expected Problems, got %v", err)
	}
	wantFields := []string{
		"MasterFiles.GeneralLedgerAccounts.Accounts[1].TaxonomyCode",
		"MasterFiles.GeneralLedgerAccounts.Accounts[0].GroupingCode",
		"SourceDocuments.SalesInvoices.Invoices[1].Lines[0].TaxExemptionReason",
		"SourceDocuments.SalesInvoices.Invoices[0].CustomerID",
		"SourceDocuments.Payments.Payments[0].Lines[0].Tax",
	}
	for _, wf := range wantFields {
		found := false
		for _, p := range ps {
			if p.Field == wf {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected Problem on %q, got %v", wf, ps)
		}
	}
}
