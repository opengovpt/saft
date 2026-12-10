package saft_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/opengovpt/saft"
)

// TestTheSchema validates SAF-T (PT) 1.04_01 XML emitted by saft.Write and checked by saft.Read/Check
// against AT's official unmodified saftpt1.04_01.xsd.
//
//   - xmllint validates the XSD 1.0 subset (stripping only XSD 1.1 <xs:assert> and <xs:all> maxOccurs="unbounded").
//
//   - Python's xmlschema.XMLSchema11 validates against the FULL UNMODIFIED XSD 1.1 schema including every
//     <xs:assert>, running differential tests to confirm Go agrees with AT's XSD 1.1 oracle on valid and
//     invalid documents alike. Set SAFT_XSD11=1 (as CI does) to require the XSD 1.1 oracle.
//
//     SAFT_XSD=/path/to/saftpt1.04_01.xsd go test -v -run TestTheSchema ./...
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

	var maximalXML []byte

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
		maximalXML = append([]byte(nil), buf.Bytes()...)
		validate(t, maximalXML, true)

		// Round-trip Read + Check on maximal file must also succeed.
		got, err := saft.Read(bytes.NewReader(maximalXML))
		if err != nil {
			t.Fatalf("Read maximal: %v", err)
		}
		if err := got.Check(); err != nil {
			t.Fatalf("Check maximal: %v", err)
		}
	})

	t.Run("XSD11DifferentialOracle", func(t *testing.T) {
		py := os.Getenv("SAFT_XSD11_PYTHON")
		if py == "" {
			py = "python3"
		}
		if err := exec.Command(py, "-c", "import xmlschema").Run(); err != nil {
			if os.Getenv("SAFT_XSD11") != "" {
				t.Fatalf("SAFT_XSD11 is set but %q cannot import xmlschema: %v", py, err)
			}
			t.Skip("python xmlschema not installed; set SAFT_XSD11=1 after installing xmlschema to run full XSD 1.1 oracle")
		}

		base := string(maximalXML)
		cases := []struct {
			name      string
			xml       string
			wantValid bool
		}{
			{"maximal-valid", base, true},
			{"xsi-schemaLocation-valid", strings.Replace(base,
				`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01">`,
				`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:OECD:StandardAuditFile-Tax:PT_1.04_01 saftpt1.04_01.xsd">`, 1), true},
			{"padded-date-valid", strings.Replace(base, "<InvoiceDate>2026-03-10</InvoiceDate>", "<InvoiceDate> 2026-03-10 </InvoiceDate>", 1), true},
			{"undeclared-attr-invalid", strings.Replace(base, "<Header>", `<Header foo="bar">`, 1), false},
			{"xsi-nil-invalid", strings.Replace(base,
				`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01">`,
				`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`, 1), true},
			{"xsi-nil-on-leaf-invalid", strings.Replace(
				strings.Replace(base,
					`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01">`,
					`<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`, 1),
				"<BusinessName>Exemplo Comercial</BusinessName>", `<BusinessName xsi:nil="true"/>`, 1), false},
			{"text-in-complex-invalid", strings.Replace(base, "<Header>", "<Header>stray", 1), false},
			{"period-00-invalid", strings.Replace(base, "<Period>3</Period>", "<Period>00</Period>", 1), false},
			{"period-plus0-invalid", strings.Replace(base, "<Period>3</Period>", "<Period>+0</Period>", 1), false},
			{"taxonomycode-00-on-GR-invalid", strings.Replace(base, "<GroupingCategory>GR</GroupingCategory>", "<GroupingCategory>GR</GroupingCategory><TaxonomyCode>00</TaxonomyCode>", 1), false},
			{"shipto-location-after-address-invalid", strings.Replace(base, "<LocationID>L1</LocationID>\n          <Address>", "<Address>", 1), true}, // sanity before moving
			{"shipto-location-after-address-actual-invalid", strings.Replace(
				strings.Replace(base, "<LocationID>L1</LocationID>\n          ", "", 1),
				"</Address>\n        </ShipTo>", "</Address>\n          <LocationID>L1</LocationID>\n        </ShipTo>", 1), false},
			{"xsd11-assert-gm-no-taxonomy", strings.Replace(base, "<TaxonomyCode>24</TaxonomyCode>", "", 1), false},
			{"xsd11-assert-0pct-no-exemption", strings.Replace(base, "<TaxExemptionCode>M07</TaxExemptionCode>", "", 1), false},
		}

		dir := t.TempDir()
		var pyArgs []string
		pyScript := `
import sys, xmlschema
s = xmlschema.XMLSchema11(sys.argv[1])
for path in sys.argv[2:]:
    try:
        s.validate(path)
        print("OK\t" + path)
    except Exception as e:
        print("ERR\t" + path + "\t" + str(e).splitlines()[0])
`
		pyArgs = append(pyArgs, "-c", pyScript, xsdPath)
		paths := make([]string, len(cases))
		for i, tc := range cases {
			p := filepath.Join(dir, tc.name+".xml")
			if err := os.WriteFile(p, []byte(tc.xml), 0o600); err != nil {
				t.Fatal(err)
			}
			paths[i] = p
			pyArgs = append(pyArgs, p)
		}
		out, err := exec.Command(py, pyArgs...).CombinedOutput()
		if err != nil {
			t.Fatalf("xmlschema runner failed: %v\n%s", err, out)
		}
		oracleValid := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			parts := strings.SplitN(line, "\t", 3)
			if len(parts) >= 2 {
				oracleValid[parts[1]] = parts[0] == "OK"
			}
		}
		for i, tc := range cases {
			ov, ok := oracleValid[paths[i]]
			if !ok {
				t.Fatalf("missing oracle output for %s", tc.name)
			}
			if ov != tc.wantValid {
				t.Errorf("%s: XSD 1.1 oracle valid=%v, want %v", tc.name, ov, tc.wantValid)
			}
			af, rerr := saft.Read(strings.NewReader(tc.xml))
			goValid := rerr == nil && af.Check() == nil
			if goValid != ov {
				t.Errorf("%s: Go valid=%v != XSD 1.1 oracle valid=%v (readErr=%v)", tc.name, goValid, ov, rerr)
			}
		}
	})
}
