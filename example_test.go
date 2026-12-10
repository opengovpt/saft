package saft_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log"

	"github.com/opengovpt/saft"
)

func ExampleWrite() {
	af := &saft.AuditFile{
		Header: saft.Header{
			AuditFileVersion:          saft.Version,
			CompanyID:                 "599999993",
			TaxRegistrationNumber:     "599999993",
			TaxAccountingBasis:        "F",
			CompanyName:               "Empresa Exemplo, Lda.",
			CompanyAddress:            saft.Address{AddressDetail: "Rua da Liberdade 10", City: "Lisboa", PostalCode: "1250-096", Country: "PT"},
			FiscalYear:                2026,
			StartDate:                 "2026-03-01",
			EndDate:                   "2026-03-31",
			CurrencyCode:              saft.CurrencyEUR,
			DateCreated:               "2026-04-02",
			TaxEntity:                 "Global",
			ProductCompanyTaxID:       "599999993",
			SoftwareCertificateNumber: 0,
			ProductID:                 "OpenGovSAFT/OpenGovPT",
			ProductVersion:            "0.1.0",
		},
		MasterFiles: saft.MasterFiles{
			Customers: []saft.Customer{{
				CustomerID:           "C001",
				AccountID:            "Desconhecido",
				CustomerTaxID:        saft.ConsumidorFinal,
				CompanyName:          "Consumidor Final",
				BillingAddress:       saft.Address{AddressDetail: "Desconhecido", City: "Lisboa", PostalCode: "1000-001", Country: "PT"},
				SelfBillingIndicator: 0,
			}},
			Products: []saft.Product{{
				ProductType:        "S",
				ProductCode:        "SERV01",
				ProductDescription: "Consultoria técnica",
				ProductNumberCode:  "SERV01",
			}},
			TaxTable: &saft.TaxTable{
				Entries: []saft.TaxTableEntry{{
					TaxType:          "IVA",
					TaxCountryRegion: "PT",
					TaxCode:          "NOR",
					Description:      "IVA taxa normal",
					TaxPercentage:    "23.00",
				}},
			},
		},
		SourceDocuments: &saft.SourceDocuments{
			SalesInvoices: &saft.SalesInvoices{
				NumberOfEntries: 1,
				TotalDebit:      "0.00",
				TotalCredit:     "100.00",
				Invoices: []saft.Invoice{{
					InvoiceNo:       "FT A2026/1",
					ATCUD:           "JJJ12345-1",
					DocumentStatus:  saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-10T10:00:00", SourceID: "admin", SourceBilling: "P"},
					Hash:            "0",
					HashControl:     "1",
					InvoiceDate:     "2026-03-10",
					InvoiceType:     "FT",
					SpecialRegimes:  saft.SpecialRegimes{},
					SourceID:        "admin",
					SystemEntryDate: "2026-03-10T10:00:00",
					CustomerID:      "C001",
					Lines: []saft.InvoiceLine{{
						LineNumber:         1,
						ProductCode:        "SERV01",
						ProductDescription: "Consultoria técnica",
						Quantity:           "1",
						UnitOfMeasure:      "UN",
						UnitPrice:          "100.00",
						TaxPointDate:       "2026-03-10",
						Description:        "Consultoria",
						CreditAmount:       "100.00",
						Tax:                saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
						SettlementAmount:   "0.00",
					}},
					DocumentTotals: saft.InvoiceTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
		},
	}

	var buf bytes.Buffer
	if err := saft.Write(&buf, af); err != nil {
		log.Fatal(err)
	}
	parsed, err := saft.Read(&buf)
	if err != nil {
		log.Fatal(err)
	}
	if err := parsed.Check(); err != nil {
		log.Fatal(err)
	}
	summary := saft.Summarize(parsed)
	fmt.Printf("%s: %d invoice, gross %s EUR, issues %d\n",
		summary.CompanyName, summary.SalesInvoices.ActualEntries, summary.SalesInvoices.TotalGross, len(summary.ReconciliationIssues))
	// Output:
	// Empresa Exemplo, Lda.: 1 invoice, gross 123.00 EUR, issues 0
}

func ExampleVerifyHashes() {
	// Portaria n.º 363/2010 requires a 1024-bit RSA key.
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		log.Fatal(err)
	}
	h1, err := saft.SignHash("2026-03-10", "2026-03-10T10:00:00", "FT A2026/1", "123.00", "", priv)
	if err != nil {
		log.Fatal(err)
	}
	h2, err := saft.SignHash("2026-03-11", "2026-03-11T12:00:00", "FT A2026/2", "61.50", h1, priv)
	if err != nil {
		log.Fatal(err)
	}
	af := &saft.AuditFile{
		SourceDocuments: &saft.SourceDocuments{
			SalesInvoices: &saft.SalesInvoices{
				Invoices: []saft.Invoice{
					{InvoiceNo: "FT A2026/1", InvoiceDate: "2026-03-10", SystemEntryDate: "2026-03-10T10:00:00", Hash: h1, DocumentTotals: saft.InvoiceTotals{GrossTotal: "123.00"}},
					{InvoiceNo: "FT A2026/2", InvoiceDate: "2026-03-11", SystemEntryDate: "2026-03-11T12:00:00", Hash: h2, DocumentTotals: saft.InvoiceTotals{GrossTotal: "61.50"}},
				},
			},
		},
	}
	res := saft.VerifyHashes(af, &priv.PublicKey)
	fmt.Printf("valid=%v checked=%d hashCharsLen=%d\n", res.Valid, res.Checked, len(saft.HashCharacters(h1)))
	// Output:
	// valid=true checked=2 hashCharsLen=4
}

func ExampleValidNIF() {
	fmt.Println(saft.ValidNIF("599999993"))
	fmt.Println(saft.ValidNIF("123456780"))
	// Output:
	// true
	// false
}
