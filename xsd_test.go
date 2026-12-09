package saft_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/opengovpt/saft"
)

// TestTheSchema validates SAF-T (PT) 1.04_01 XML emitted by saft.Write against AT's official
// saftpt1.04_01.xsd using xmllint.
//
// Because AT's official XSD uses XSD 1.1 <xs:assert> and maxOccurs="unbounded" inside <xs:all>
// (which libxml2's XSD 1.0 validator does not parse), this test strips only those XSD 1.1
// clauses from the official file into a temporary copy, while saft.AuditFile.Check enforces
// every XSD 1.1 assertion directly in Go.
//
//	SAFT_XSD=/path/to/saftpt1.04_01.xsd go test -v -run TestTheSchema ./...
func TestTheSchema(t *testing.T) {
	xsdPath := os.Getenv("SAFT_XSD")
	if xsdPath == "" {
		t.Skip("set SAFT_XSD to AT's official saftpt1.04_01.xsd")
	}
	xmllint, err := exec.LookPath("xmllint")
	if err != nil {
		t.Fatalf("xmllint not found in PATH: %v", err)
	}

	raw, err := os.ReadFile(xsdPath)
	if err != nil {
		t.Fatalf("read SAFT_XSD: %v", err)
	}
	// Strip XSD 1.1 <xs:assert .../> blocks and maxOccurs="unbounded" on DebitLine/CreditLine inside <xs:all>.
	reAssert := regexp.MustCompile(`(?s)<xs:assert\b[^>]*/>`)
	compat := reAssert.ReplaceAll(raw, nil)
	reAllUnbounded := regexp.MustCompile(`(<xs:element name="(?:DebitLine|CreditLine)"\s+)maxOccurs="unbounded"`)
	compat = reAllUnbounded.ReplaceAll(compat, []byte(`$1`))

	compatPath := filepath.Join(t.TempDir(), "saftpt1.04_01.xsd10.xsd")
	if err := os.WriteFile(compatPath, compat, 0o600); err != nil {
		t.Fatal(err)
	}

	validate := func(t *testing.T, xmlBytes []byte, wantValid bool) {
		t.Helper()
		cmd := exec.Command(xmllint, "--noout", "--nonet", "--schema", compatPath, "-")
		cmd.Stdin = bytes.NewReader(xmlBytes)
		out, err := cmd.CombinedOutput()
		if wantValid && err != nil {
			t.Fatalf("xmllint rejected valid SAF-T XML:\n%s\noutput:\n%s", xmlBytes, out)
		}
		if !wantValid && err == nil {
			t.Fatalf("xmllint unexpectedly accepted invalid SAF-T XML")
		}
	}

	t.Run("IntegratedFullFile", func(t *testing.T) {
		af := sampleIntegratedAuditFile(t, nil)
		var buf bytes.Buffer
		if err := saft.Write(&buf, af); err != nil {
			t.Fatalf("Write: %v", err)
		}
		validate(t, buf.Bytes(), true)

		// Negative control 1: broken keyref (CustomerID not in MasterFiles) must fail xmllint.
		badKeyref := bytes.Replace(buf.Bytes(), []byte("<CustomerID>C001</CustomerID>"), []byte("<CustomerID>GHOST</CustomerID>"), 1)
		validate(t, badKeyref, false)

		// Negative control 2: wrong AuditFileVersion must fail xmllint.
		badVer := bytes.Replace(buf.Bytes(), []byte("<AuditFileVersion>1.04_01</AuditFileVersion>"), []byte("<AuditFileVersion>1.03_01</AuditFileVersion>"), 1)
		validate(t, badVer, false)
	})

	t.Run("BillingOnlyFile", func(t *testing.T) {
		af := sampleIntegratedAuditFile(t, nil)
		af.Header.TaxAccountingBasis = "F"
		af.MasterFiles.GeneralLedgerAccounts = nil
		af.MasterFiles.Suppliers = nil
		af.GeneralLedgerEntries = nil
		af.SourceDocuments.MovementOfGoods = nil
		af.SourceDocuments.WorkingDocuments = nil
		af.SourceDocuments.Payments = nil
		af.MasterFiles.Customers[0].AccountID = saft.Unknown

		var buf bytes.Buffer
		if err := saft.Write(&buf, af); err != nil {
			t.Fatalf("Write billing-only: %v", err)
		}
		validate(t, buf.Bytes(), true)
	})

	t.Run("MaximalOptionalFieldsFile", func(t *testing.T) {
		af := sampleIntegratedAuditFile(t, nil)
		af.Header.BusinessName = "Exemplo Comercial"
		af.Header.CompanyAddress.BuildingNumber = "10"
		af.Header.CompanyAddress.StreetName = "Rua da Liberdade"
		af.Header.CompanyAddress.Region = "Lisboa"
		af.Header.Telephone = "+351210000000"
		af.Header.Fax = "+351210000001"
		af.Header.Email = "faturacao@exemplo.pt"
		af.Header.Website = "https://exemplo.pt"
		af.Header.HeaderComment = "Ficheiro de teste maximal"
		af.MasterFiles.Customers[0].Contact = "Maria Silva"
		af.MasterFiles.Customers[0].Email = "cliente@exemplo.pt"
		inv := &af.SourceDocuments.SalesInvoices.Invoices[0]
		inv.DocumentStatus.Reason = "Normal"
		inv.Period = 3
		inv.EACCode = "62010"
		inv.ShipTo = &saft.ShippingPoint{
			DeliveryIDs:  []string{"D-1"},
			DeliveryDate: "2026-03-10",
			WarehouseID:  "W1",
			LocationID:   "L1",
			Address:      &saft.Address{AddressDetail: "Av. da Republica 5", City: "Lisboa", PostalCode: "1050-185", Country: "PT"},
		}
		inv.ShipFrom = &saft.ShippingPoint{
			DeliveryDate: "2026-03-10",
			Address:      &saft.Address{AddressDetail: "Rua A 1", City: "Lisboa", PostalCode: "1000-001", Country: "PT"},
		}
		inv.MovementStartTime = "2026-03-10T09:00:00"
		inv.MovementEndTime = "2026-03-10T10:00:00"
		inv.Lines[0].OrderReferences = []saft.OrderReference{{OriginatingON: "ORD-1", OrderDate: "2026-03-09"}}
		inv.Lines[0].ProductSerialNumber = &saft.ProductSerialNumber{SerialNumbers: []string{"SN-001"}}
		inv.Lines[0].CustomsInformation = &saft.CustomsInformation{ARCNos: []string{"26PT00000000000000001"}, IECAmount: "0.00"}
		inv.DocumentTotals.Currency = &saft.Currency{CurrencyCode: "USD", CurrencyAmount: "130.00", ExchangeRate: "1.05"}
		inv.DocumentTotals.Settlements = []saft.Settlement{{SettlementDiscount: "Pronto", SettlementAmount: "0.00", SettlementDate: "2026-03-10"}}
		inv.DocumentTotals.Payments = []saft.PaymentMethod{{PaymentMechanism: "TB", PaymentAmount: "123.00", PaymentDate: "2026-03-10"}}

		var buf bytes.Buffer
		if err := saft.Write(&buf, af); err != nil {
			t.Fatalf("Write maximal: %v", err)
		}
		validate(t, buf.Bytes(), true)

		// Round-trip Read + Check on maximal file must also succeed.
		got, err := saft.Read(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatalf("Read maximal: %v", err)
		}
		if err := got.Check(); err != nil {
			t.Fatalf("Check maximal: %v", err)
		}
	})
}
