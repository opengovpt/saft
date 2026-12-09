package saft

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	reCompanyID        = regexp.MustCompile(`^(([0-9]{9})+|[^^]+ [0-9/]+)$`)
	reDocNo            = regexp.MustCompile(`^[^ ]+ [^/^ ]+/[0-9]+$`)
	reProductID        = regexp.MustCompile(`^[^/]+/[^/]+$`)
	reHashControl      = regexp.MustCompile(`^([0-9]+|[0-9]+\.[0-9]+|[0-9]+-[A-Z]{2}M [^/^ ]+/[0-9]+|[0-9]+-[A-Z]{2}D [^ ]+ [^/^ ]+/[0-9]+)$`)
	reTransactionID    = regexp.MustCompile(`^[1-9][0-9]{3}-[01][0-9]-[0-3][0-9] [^ ]{1,30} [^ ]{1,20}$`)
	reEACCode          = regexp.MustCompile(`^[0-9]{5}$`)
	reCNCode           = regexp.MustCompile(`^[0-9]{8}$`)
	reUNNumber         = regexp.MustCompile(`^[0-9]{4}$`)
	reTaxExemptionCode = regexp.MustCompile(`^(M[0-9]{2})+$`)
	reTaxCode          = regexp.MustCompile(`^(RED|INT|NOR|ISE|OUT|[a-zA-Z0-9.]+|NS|NA)$`)
	reISO2             = regexp.MustCompile(`^[A-Z]{2}$`)
	reTaxRegion        = regexp.MustCompile(`^([A-Z]{2}|PT-AC|PT-MA)$`)
	reCurrencyNonEUR   = regexp.MustCompile(`^[A-Z]{3}$`)
	reNonSpace         = regexp.MustCompile(`^[^ ]+$`)
	reNonNegDecimal    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	reATCUD            = regexp.MustCompile(`^(0|[A-Za-z0-9]{8})-[1-9][0-9]{0,24}$`)
)

// ValidNIF reports whether s is a valid 9-digit Portuguese NIF (official prefix + mod-11 check digit,
// including 999999990 for unidentified final consumers).
func ValidNIF(s string) bool {
	if len(s) != 9 {
		return false
	}
	for i := 0; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	switch s[0] {
	case '1', '2', '3', '5', '6', '8':
	default:
		switch s[:2] {
		case "45", "70", "71", "72", "74", "75", "77", "78", "79", "90", "91", "98", "99":
		default:
			return false
		}
	}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += int(s[i]-'0') * (9 - i)
	}
	rem := sum % 11
	check := 11 - rem
	if rem < 2 {
		check = 0
	}
	return int(s[8]-'0') == check
}

// ValidDocumentNo reports whether s matches SAF-T PT InvoiceNo / DocumentNumber / PaymentRefNo.
func ValidDocumentNo(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= 60 && reDocNo.MatchString(s)
}

// ValidATCUD reports whether s matches Portaria n.º 195/2020's `<ValidationCode>-<Seq>` format.
func ValidATCUD(s string) bool {
	return len(s) <= 100 && reATCUD.MatchString(s)
}

// ValidDate reports whether s is a valid YYYY-MM-DD date.
func ValidDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Format("2006-01-02") == s
}

// ValidDateTime reports whether s is a valid xsd:dateTime.
func ValidDateTime(s string) bool {
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04:05.999999999", time.RFC3339, time.RFC3339Nano} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// ValidDecimal reports whether s is a non-negative decimal (SAFdecimalType / SAFmonetaryType).
func ValidDecimal(s string) bool {
	return reNonNegDecimal.MatchString(s)
}

func isZeroDecimal(s string) bool {
	if !ValidDecimal(s) {
		return false
	}
	r, ok := new(big.Rat).SetString(s)
	return ok && r.Sign() == 0
}

func validText(s string, min, max int) bool {
	n := utf8.RuneCountInString(s)
	return n >= min && n <= max
}

func validBinary(v int) bool { return v == 0 || v == 1 }

// Check validates af against AT's official SAF-T (PT) 1.04_01 XSD, including all XSD 1.1
// <xs:assert> rules, <xs:unique> keys and <xs:keyref> referential integrity constraints.
func (af *AuditFile) Check() error {
	if af == nil {
		return Problems{{Field: "AuditFile", Message: "audit file is nil"}}
	}
	var ps Problems

	af.Header.check(&ps)

	accountIDs := map[string]bool{}
	customerIDs := map[string]bool{}
	supplierIDs := map[string]bool{}
	productCodes := map[string]bool{}

	af.MasterFiles.check(&ps, accountIDs, customerIDs, supplierIDs, productCodes)

	if af.GeneralLedgerEntries != nil {
		af.GeneralLedgerEntries.check(&ps, accountIDs, customerIDs, supplierIDs)
	}
	if af.SourceDocuments != nil {
		af.SourceDocuments.check(&ps, customerIDs, supplierIDs, productCodes)
	}
	return ps.err()
}

func (h Header) check(ps *Problems) {
	if h.AuditFileVersion != Version {
		ps.add("Header.AuditFileVersion", "must be "+Version)
	}
	if !validText(h.CompanyID, 1, 50) || !reCompanyID.MatchString(h.CompanyID) {
		ps.add("Header.CompanyID", "must be a 9-digit NIF or '<Conservatoria> <RegNumber>' (1..50 chars)")
	}
	if !ValidNIF(h.TaxRegistrationNumber) {
		ps.add("Header.TaxRegistrationNumber", "must be a valid 9-digit Portuguese NIF")
	}
	if _, ok := Find(TaxAccountingBases, h.TaxAccountingBasis); !ok {
		ps.add("Header.TaxAccountingBasis", "must be one of C, E, F, I, P, R, S, T")
	}
	if !validText(h.CompanyName, 1, 100) {
		ps.add("Header.CompanyName", "must be 1..100 characters")
	}
	if h.BusinessName != "" && !validText(h.BusinessName, 1, 60) {
		ps.add("Header.BusinessName", "must be 1..60 characters")
	}
	h.CompanyAddress.check(ps, "Header.CompanyAddress", false)
	if h.FiscalYear < 2000 || h.FiscalYear > 9999 {
		ps.add("Header.FiscalYear", "must be between 2000 and 9999")
	}
	if !ValidDate(h.StartDate) || h.StartDate < "2000-01-01" {
		ps.add("Header.StartDate", "must be a valid YYYY-MM-DD date (>= 2000-01-01)")
	}
	if !ValidDate(h.EndDate) || h.EndDate < "2000-01-01" {
		ps.add("Header.EndDate", "must be a valid YYYY-MM-DD date (>= 2000-01-01)")
	}
	if ValidDate(h.StartDate) && ValidDate(h.EndDate) && h.StartDate > h.EndDate {
		ps.add("Header.EndDate", "must be on or after StartDate")
	}
	if h.CurrencyCode != CurrencyEUR {
		ps.add("Header.CurrencyCode", "must be EUR")
	}
	if !ValidDate(h.DateCreated) || h.DateCreated < "2000-01-01" {
		ps.add("Header.DateCreated", "must be a valid YYYY-MM-DD date (>= 2000-01-01)")
	}
	if !validText(h.TaxEntity, 1, 20) {
		ps.add("Header.TaxEntity", "must be 1..20 characters (e.g. Global)")
	}
	if !validText(h.ProductCompanyTaxID, 1, 30) {
		ps.add("Header.ProductCompanyTaxID", "must be 1..30 characters")
	}
	if h.SoftwareCertificateNumber < 0 {
		ps.add("Header.SoftwareCertificateNumber", "must be >= 0")
	}
	if !validText(h.ProductID, 3, 255) || !reProductID.MatchString(h.ProductID) {
		ps.add("Header.ProductID", "must match '<ProductName>/<CompanyName>' (3..255 chars)")
	}
	if !validText(h.ProductVersion, 1, 30) {
		ps.add("Header.ProductVersion", "must be 1..30 characters")
	}
	if h.HeaderComment != "" && !validText(h.HeaderComment, 1, 255) {
		ps.add("Header.HeaderComment", "must be at most 255 characters")
	}
	if h.Telephone != "" && !validText(h.Telephone, 1, 20) {
		ps.add("Header.Telephone", "must be at most 20 characters")
	}
	if h.Fax != "" && !validText(h.Fax, 1, 20) {
		ps.add("Header.Fax", "must be at most 20 characters")
	}
	if h.Email != "" && !validText(h.Email, 1, 254) {
		ps.add("Header.Email", "must be at most 254 characters")
	}
	if h.Website != "" && !validText(h.Website, 1, 60) {
		ps.add("Header.Website", "must be at most 60 characters")
	}
}

func (a Address) check(ps *Problems, prefix string, allowUnknownCountry bool) {
	if a.BuildingNumber != "" && !validText(a.BuildingNumber, 1, 10) {
		ps.add(prefix+".BuildingNumber", "must be at most 10 characters")
	}
	if a.StreetName != "" && !validText(a.StreetName, 1, 200) {
		ps.add(prefix+".StreetName", "must be at most 200 characters")
	}
	if !validText(a.AddressDetail, 1, 210) {
		ps.add(prefix+".AddressDetail", "must be 1..210 characters")
	}
	if !validText(a.City, 1, 50) {
		ps.add(prefix+".City", "must be 1..50 characters")
	}
	if !validText(a.PostalCode, 1, 20) {
		ps.add(prefix+".PostalCode", "must be 1..20 characters")
	}
	if a.Region != "" && !validText(a.Region, 1, 50) {
		ps.add(prefix+".Region", "must be at most 50 characters")
	}
	if allowUnknownCountry {
		if a.Country != Unknown && !reISO2.MatchString(a.Country) {
			ps.add(prefix+".Country", "must be an ISO-2 country code or Desconhecido")
		}
	} else if !reISO2.MatchString(a.Country) {
		ps.add(prefix+".Country", "must be an ISO-2 country code")
	}
}

func (m MasterFiles) check(ps *Problems, accountIDs, customerIDs, supplierIDs, productCodes map[string]bool) {
	if m.GeneralLedgerAccounts != nil {
		gla := m.GeneralLedgerAccounts
		if _, ok := Find(TaxonomyReferences, gla.TaxonomyReference); !ok {
			ps.add("MasterFiles.GeneralLedgerAccounts.TaxonomyReference", "must be one of S, M, N, O")
		}
		if len(gla.Accounts) == 0 {
			ps.add("MasterFiles.GeneralLedgerAccounts.Accounts", "at least one Account is required")
		}
		// Pass 1: collect AccountIDs and check unique + local fields + XSD 1.1 asserts.
		for i, a := range gla.Accounts {
			p := fmt.Sprintf("MasterFiles.GeneralLedgerAccounts.Accounts[%d]", i)
			if !validText(a.AccountID, 2, 30) || strings.ContainsRune(a.AccountID, '^') {
				ps.add(p+".AccountID", "must be 2..30 characters without '^'")
			} else if accountIDs[a.AccountID] {
				ps.add(p+".AccountID", "duplicate AccountID")
			} else {
				accountIDs[a.AccountID] = true
			}
			if !validText(a.AccountDescription, 1, 100) {
				ps.add(p+".AccountDescription", "must be 1..100 characters")
			}
			checkDec(ps, p+".OpeningDebitBalance", a.OpeningDebitBalance)
			checkDec(ps, p+".OpeningCreditBalance", a.OpeningCreditBalance)
			checkDec(ps, p+".ClosingDebitBalance", a.ClosingDebitBalance)
			checkDec(ps, p+".ClosingCreditBalance", a.ClosingCreditBalance)
			if _, ok := Find(GroupingCategories, a.GroupingCategory); !ok {
				ps.add(p+".GroupingCategory", "must be one of GR, GA, GM, AR, AA, AM")
			} else {
				// XSD 1.1 assert 1: TaxonomyCode iff GroupingCategory == GM.
				if a.GroupingCategory == "GM" {
					if a.TaxonomyCode < 1 || a.TaxonomyCode > 999 {
						ps.add(p+".TaxonomyCode", "required (1..999) when GroupingCategory is GM")
					}
				} else if a.TaxonomyCode != 0 {
					ps.add(p+".TaxonomyCode", "must be omitted unless GroupingCategory is GM")
				}
				// XSD 1.1 assert 2: GR/AR forbid GroupingCode; GA/AA/GM/AM require GroupingCode.
				if a.GroupingCategory == "GR" || a.GroupingCategory == "AR" {
					if a.GroupingCode != "" {
						ps.add(p+".GroupingCode", "must be omitted when GroupingCategory is "+a.GroupingCategory)
					}
				} else if a.GroupingCode == "" {
					ps.add(p+".GroupingCode", "required when GroupingCategory is "+a.GroupingCategory)
				}
			}
		}
		// Pass 2: keyref GroupingCode -> AccountID.
		for i, a := range gla.Accounts {
			if a.GroupingCode != "" && !accountIDs[a.GroupingCode] {
				ps.add(fmt.Sprintf("MasterFiles.GeneralLedgerAccounts.Accounts[%d].GroupingCode", i),
					"references unknown AccountID "+a.GroupingCode)
			}
		}
	}

	for i, c := range m.Customers {
		p := fmt.Sprintf("MasterFiles.Customers[%d]", i)
		if !validText(c.CustomerID, 1, 30) {
			ps.add(p+".CustomerID", "must be 1..30 characters")
		} else if customerIDs[c.CustomerID] {
			ps.add(p+".CustomerID", "duplicate CustomerID")
		} else {
			customerIDs[c.CustomerID] = true
		}
		if !validText(c.AccountID, 1, 30) || (c.AccountID != Unknown && strings.ContainsRune(c.AccountID, '^')) {
			ps.add(p+".AccountID", "must be 1..30 characters (or Desconhecido)")
		}
		if !validText(c.CustomerTaxID, 1, 30) {
			ps.add(p+".CustomerTaxID", "must be 1..30 characters")
		} else if c.BillingAddress.Country == "PT" && !ValidNIF(c.CustomerTaxID) {
			ps.add(p+".CustomerTaxID", "must be a valid 9-digit Portuguese NIF when BillingAddress.Country is PT")
		}
		if !validText(c.CompanyName, 1, 100) {
			ps.add(p+".CompanyName", "must be 1..100 characters")
		}
		c.BillingAddress.check(ps, p+".BillingAddress", true)
		for j, st := range c.ShipToAddresses {
			st.check(ps, fmt.Sprintf("%s.ShipToAddresses[%d]", p, j), true)
		}
		if !validBinary(c.SelfBillingIndicator) {
			ps.add(p+".SelfBillingIndicator", "must be 0 or 1")
		}
	}

	for i, s := range m.Suppliers {
		p := fmt.Sprintf("MasterFiles.Suppliers[%d]", i)
		if !validText(s.SupplierID, 1, 30) {
			ps.add(p+".SupplierID", "must be 1..30 characters")
		} else if supplierIDs[s.SupplierID] {
			ps.add(p+".SupplierID", "duplicate SupplierID")
		} else {
			supplierIDs[s.SupplierID] = true
		}
		if !validText(s.AccountID, 1, 30) || (s.AccountID != Unknown && strings.ContainsRune(s.AccountID, '^')) {
			ps.add(p+".AccountID", "must be 1..30 characters (or Desconhecido)")
		}
		if !validText(s.SupplierTaxID, 1, 30) {
			ps.add(p+".SupplierTaxID", "must be 1..30 characters")
		} else if s.BillingAddress.Country == "PT" && !ValidNIF(s.SupplierTaxID) {
			ps.add(p+".SupplierTaxID", "must be a valid 9-digit Portuguese NIF when BillingAddress.Country is PT")
		}
		if !validText(s.CompanyName, 1, 100) {
			ps.add(p+".CompanyName", "must be 1..100 characters")
		}
		s.BillingAddress.check(ps, p+".BillingAddress", false)
		for j, sf := range s.ShipFromAddresses {
			sf.check(ps, fmt.Sprintf("%s.ShipFromAddresses[%d]", p, j), false)
		}
		if !validBinary(s.SelfBillingIndicator) {
			ps.add(p+".SelfBillingIndicator", "must be 0 or 1")
		}
	}

	for i, pr := range m.Products {
		p := fmt.Sprintf("MasterFiles.Products[%d]", i)
		if _, ok := Find(ProductTypes, pr.ProductType); !ok {
			ps.add(p+".ProductType", "must be one of P, S, O, E, I")
		}
		if !validText(pr.ProductCode, 1, 60) {
			ps.add(p+".ProductCode", "must be 1..60 characters")
		} else if productCodes[pr.ProductCode] {
			ps.add(p+".ProductCode", "duplicate ProductCode")
		} else {
			productCodes[pr.ProductCode] = true
		}
		if pr.ProductGroup != "" && !validText(pr.ProductGroup, 1, 50) {
			ps.add(p+".ProductGroup", "must be at most 50 characters")
		}
		if !validText(pr.ProductDescription, 2, 200) {
			ps.add(p+".ProductDescription", "must be 2..200 characters")
		}
		if !validText(pr.ProductNumberCode, 1, 60) {
			ps.add(p+".ProductNumberCode", "must be 1..60 characters")
		}
		if pr.CustomsDetails != nil {
			for j, cn := range pr.CustomsDetails.CNCodes {
				if !reCNCode.MatchString(cn) {
					ps.add(fmt.Sprintf("%s.CustomsDetails.CNCodes[%d]", p, j), "must be 8 digits")
				}
			}
			for j, un := range pr.CustomsDetails.UNNumbers {
				if !reUNNumber.MatchString(un) {
					ps.add(fmt.Sprintf("%s.CustomsDetails.UNNumbers[%d]", p, j), "must be 4 digits")
				}
			}
		}
	}

	if m.TaxTable != nil {
		if len(m.TaxTable.Entries) == 0 {
			ps.add("MasterFiles.TaxTable.Entries", "at least one TaxTableEntry is required")
		}
		for i, te := range m.TaxTable.Entries {
			p := fmt.Sprintf("MasterFiles.TaxTable.Entries[%d]", i)
			if _, ok := Find(TaxTypes, te.TaxType); !ok {
				ps.add(p+".TaxType", "must be one of IVA, IS, NS")
			}
			if !reTaxRegion.MatchString(te.TaxCountryRegion) {
				ps.add(p+".TaxCountryRegion", "must be an ISO-2 country code, PT-AC or PT-MA")
			}
			if !validText(te.TaxCode, 1, 10) || !reTaxCode.MatchString(te.TaxCode) {
				ps.add(p+".TaxCode", "must be 1..10 valid TaxCode characters")
			}
			if !validText(te.Description, 1, 255) {
				ps.add(p+".Description", "must be 1..255 characters")
			}
			if te.TaxExpirationDate != "" && !ValidDate(te.TaxExpirationDate) {
				ps.add(p+".TaxExpirationDate", "must be a valid YYYY-MM-DD date")
			}
			checkTaxChoice(ps, p, te.TaxPercentage, te.TaxAmount)
		}
	}
}

func (gl GeneralLedgerEntries) check(ps *Problems, accountIDs, customerIDs, supplierIDs map[string]bool) {
	if gl.NumberOfEntries < 0 {
		ps.add("GeneralLedgerEntries.NumberOfEntries", "must be >= 0")
	}
	checkDec(ps, "GeneralLedgerEntries.TotalDebit", gl.TotalDebit)
	checkDec(ps, "GeneralLedgerEntries.TotalCredit", gl.TotalCredit)

	journalIDs := map[string]bool{}
	txIDs := map[string]bool{}
	for i, j := range gl.Journals {
		jp := fmt.Sprintf("GeneralLedgerEntries.Journals[%d]", i)
		if !validText(j.JournalID, 1, 30) || !reNonSpace.MatchString(j.JournalID) {
			ps.add(jp+".JournalID", "must be 1..30 non-space characters")
		} else if journalIDs[j.JournalID] {
			ps.add(jp+".JournalID", "duplicate JournalID")
		} else {
			journalIDs[j.JournalID] = true
		}
		if !validText(j.Description, 1, 200) {
			ps.add(jp+".Description", "must be 1..200 characters")
		}
		for k, tx := range j.Transactions {
			tp := fmt.Sprintf("%s.Transactions[%d]", jp, k)
			if !validText(tx.TransactionID, 1, 70) || !reTransactionID.MatchString(tx.TransactionID) {
				ps.add(tp+".TransactionID", "must match 'YYYY-MM-DD <JournalID> <DocArchivalNumber>'")
			} else if txIDs[tx.TransactionID] {
				ps.add(tp+".TransactionID", "duplicate TransactionID")
			} else {
				txIDs[tx.TransactionID] = true
			}
			if tx.Period < 1 || tx.Period > 16 {
				ps.add(tp+".Period", "must be between 1 and 16")
			}
			if !ValidDate(tx.TransactionDate) {
				ps.add(tp+".TransactionDate", "must be a valid YYYY-MM-DD date")
			}
			if !validText(tx.SourceID, 1, 30) {
				ps.add(tp+".SourceID", "must be 1..30 characters")
			}
			if !validText(tx.Description, 1, 200) {
				ps.add(tp+".Description", "must be 1..200 characters")
			}
			if !validText(tx.DocArchivalNumber, 1, 20) || !reNonSpace.MatchString(tx.DocArchivalNumber) {
				ps.add(tp+".DocArchivalNumber", "must be 1..20 non-space characters")
			}
			if _, ok := Find(TransactionTypes, tx.TransactionType); !ok {
				ps.add(tp+".TransactionType", "must be one of N, R, A, J")
			}
			if !ValidDate(tx.GLPostingDate) {
				ps.add(tp+".GLPostingDate", "must be a valid YYYY-MM-DD date")
			}
			if tx.CustomerID != "" && tx.SupplierID != "" {
				ps.add(tp, "set either CustomerID or SupplierID, not both")
			}
			if tx.CustomerID != "" && !customerIDs[tx.CustomerID] {
				ps.add(tp+".CustomerID", "references unknown CustomerID "+tx.CustomerID)
			}
			if tx.SupplierID != "" && !supplierIDs[tx.SupplierID] {
				ps.add(tp+".SupplierID", "references unknown SupplierID "+tx.SupplierID)
			}
			if len(tx.Lines.DebitLines) == 0 {
				ps.add(tp+".Lines.DebitLines", "at least one DebitLine is required")
			}
			if len(tx.Lines.CreditLines) == 0 {
				ps.add(tp+".Lines.CreditLines", "at least one CreditLine is required")
			}
			for m, dl := range tx.Lines.DebitLines {
				lp := fmt.Sprintf("%s.Lines.DebitLines[%d]", tp, m)
				if !validText(dl.RecordID, 1, 30) {
					ps.add(lp+".RecordID", "must be 1..30 characters")
				}
				if !accountIDs[dl.AccountID] {
					ps.add(lp+".AccountID", "references unknown AccountID "+dl.AccountID)
				}
				if !ValidDateTime(dl.SystemEntryDate) {
					ps.add(lp+".SystemEntryDate", "must be a valid xsd:dateTime")
				}
				if !validText(dl.Description, 1, 200) {
					ps.add(lp+".Description", "must be 1..200 characters")
				}
				checkDec(ps, lp+".DebitAmount", dl.DebitAmount)
			}
			for m, cl := range tx.Lines.CreditLines {
				lp := fmt.Sprintf("%s.Lines.CreditLines[%d]", tp, m)
				if !validText(cl.RecordID, 1, 30) {
					ps.add(lp+".RecordID", "must be 1..30 characters")
				}
				if !accountIDs[cl.AccountID] {
					ps.add(lp+".AccountID", "references unknown AccountID "+cl.AccountID)
				}
				if !ValidDateTime(cl.SystemEntryDate) {
					ps.add(lp+".SystemEntryDate", "must be a valid xsd:dateTime")
				}
				if !validText(cl.Description, 1, 200) {
					ps.add(lp+".Description", "must be 1..200 characters")
				}
				checkDec(ps, lp+".CreditAmount", cl.CreditAmount)
			}
		}
	}
}

func (sd SourceDocuments) check(ps *Problems, customerIDs, supplierIDs, productCodes map[string]bool) {
	if sd.SalesInvoices != nil {
		si := sd.SalesInvoices
		if si.NumberOfEntries < 0 {
			ps.add("SourceDocuments.SalesInvoices.NumberOfEntries", "must be >= 0")
		}
		checkDec(ps, "SourceDocuments.SalesInvoices.TotalDebit", si.TotalDebit)
		checkDec(ps, "SourceDocuments.SalesInvoices.TotalCredit", si.TotalCredit)
		seenInv := map[string]bool{}
		for i, inv := range si.Invoices {
			p := fmt.Sprintf("SourceDocuments.SalesInvoices.Invoices[%d]", i)
			if !ValidDocumentNo(inv.InvoiceNo) {
				ps.add(p+".InvoiceNo", "must match '<Type> <Series>/<Number>' (1..60 chars)")
			} else if seenInv[inv.InvoiceNo] {
				ps.add(p+".InvoiceNo", "duplicate InvoiceNo")
			} else {
				seenInv[inv.InvoiceNo] = true
			}
			if !ValidATCUD(inv.ATCUD) {
				ps.add(p+".ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
			}
			if _, ok := Find(InvoiceStatuses, inv.DocumentStatus.InvoiceStatus); !ok {
				ps.add(p+".DocumentStatus.InvoiceStatus", "must be one of N, S, A, R, F")
			}
			if !ValidDateTime(inv.DocumentStatus.InvoiceStatusDate) {
				ps.add(p+".DocumentStatus.InvoiceStatusDate", "must be a valid xsd:dateTime")
			}
			if !validText(inv.DocumentStatus.SourceID, 1, 30) {
				ps.add(p+".DocumentStatus.SourceID", "must be 1..30 characters")
			}
			if _, ok := Find(SourceBillings, inv.DocumentStatus.SourceBilling); !ok {
				ps.add(p+".DocumentStatus.SourceBilling", "must be one of P, I, M")
			}
			if !validText(inv.Hash, 1, 172) {
				ps.add(p+".Hash", "must be 1..172 characters (use '0' if uncertified)")
			}
			if !validText(inv.HashControl, 1, 70) || !reHashControl.MatchString(inv.HashControl) {
				ps.add(p+".HashControl", "must match SAFPTHashControl (e.g. '1' or '0')")
			}
			if inv.Period != 0 && (inv.Period < 1 || inv.Period > 12) {
				ps.add(p+".Period", "must be between 1 and 12")
			}
			if !ValidDate(inv.InvoiceDate) {
				ps.add(p+".InvoiceDate", "must be a valid YYYY-MM-DD date")
			}
			if _, ok := Find(InvoiceTypes, inv.InvoiceType); !ok {
				ps.add(p+".InvoiceType", "invalid InvoiceType")
			}
			if !validBinary(inv.SpecialRegimes.SelfBillingIndicator) {
				ps.add(p+".SpecialRegimes.SelfBillingIndicator", "must be 0 or 1")
			}
			if !validBinary(inv.SpecialRegimes.CashVATSchemeIndicator) {
				ps.add(p+".SpecialRegimes.CashVATSchemeIndicator", "must be 0 or 1")
			}
			if !validBinary(inv.SpecialRegimes.ThirdPartiesBillingIndicator) {
				ps.add(p+".SpecialRegimes.ThirdPartiesBillingIndicator", "must be 0 or 1")
			}
			if !validText(inv.SourceID, 1, 30) {
				ps.add(p+".SourceID", "must be 1..30 characters")
			}
			if inv.EACCode != "" && !reEACCode.MatchString(inv.EACCode) {
				ps.add(p+".EACCode", "must be 5 digits")
			}
			if !ValidDateTime(inv.SystemEntryDate) {
				ps.add(p+".SystemEntryDate", "must be a valid xsd:dateTime")
			}
			if inv.TransactionID != "" && !reTransactionID.MatchString(inv.TransactionID) {
				ps.add(p+".TransactionID", "must match SAFPTTransactionID")
			}
			if !customerIDs[inv.CustomerID] {
				ps.add(p+".CustomerID", "references unknown CustomerID "+inv.CustomerID)
			}
			if len(inv.Lines) == 0 {
				ps.add(p+".Lines", "at least one Line is required")
			}
			for j, l := range inv.Lines {
				lp := fmt.Sprintf("%s.Lines[%d]", p, j)
				if l.LineNumber < 0 {
					ps.add(lp+".LineNumber", "must be >= 0")
				}
				if !productCodes[l.ProductCode] {
					ps.add(lp+".ProductCode", "references unknown ProductCode "+l.ProductCode)
				}
				if !validText(l.ProductDescription, 2, 200) {
					ps.add(lp+".ProductDescription", "must be 2..200 characters")
				}
				checkDec(ps, lp+".Quantity", l.Quantity)
				if !validText(l.UnitOfMeasure, 1, 20) {
					ps.add(lp+".UnitOfMeasure", "must be 1..20 characters")
				}
				checkDec(ps, lp+".UnitPrice", l.UnitPrice)
				if !ValidDate(l.TaxPointDate) {
					ps.add(lp+".TaxPointDate", "must be a valid YYYY-MM-DD date")
				}
				if !validText(l.Description, 1, 200) {
					ps.add(lp+".Description", "must be 1..200 characters")
				}
				checkDebitCreditChoice(ps, lp, l.DebitAmount, l.CreditAmount)
				l.Tax.check(ps, lp+".Tax")
				checkLineTaxExemptionAsserts(ps, lp, &l.Tax, l.TaxExemptionReason, l.TaxExemptionCode)
				checkTaxBaseAsserts(ps, lp, l.TaxBase, l.UnitPrice, l.DebitAmount, l.CreditAmount)
			}
			checkDocTotals(ps, p+".DocumentTotals", inv.DocumentTotals.TaxPayable, inv.DocumentTotals.NetTotal, inv.DocumentTotals.GrossTotal, inv.DocumentTotals.Currency)
			for j, wt := range inv.WithholdingTax {
				wt.check(ps, fmt.Sprintf("%s.WithholdingTax[%d]", p, j))
			}
		}
	}

	if sd.MovementOfGoods != nil {
		mg := sd.MovementOfGoods
		if mg.NumberOfMovementLines < 0 {
			ps.add("SourceDocuments.MovementOfGoods.NumberOfMovementLines", "must be >= 0")
		}
		checkDec(ps, "SourceDocuments.MovementOfGoods.TotalQuantityIssued", mg.TotalQuantityIssued)
		seenDoc := map[string]bool{}
		for i, sm := range mg.StockMovements {
			p := fmt.Sprintf("SourceDocuments.MovementOfGoods.StockMovements[%d]", i)
			if !ValidDocumentNo(sm.DocumentNumber) {
				ps.add(p+".DocumentNumber", "must match '<Type> <Series>/<Number>'")
			} else if seenDoc[sm.DocumentNumber] {
				ps.add(p+".DocumentNumber", "duplicate DocumentNumber")
			} else {
				seenDoc[sm.DocumentNumber] = true
			}
			if !ValidATCUD(sm.ATCUD) {
				ps.add(p+".ATCUD", "must match '<ValidationCode>-<Seq>'")
			}
			if _, ok := Find(MovementStatuses, sm.DocumentStatus.MovementStatus); !ok {
				ps.add(p+".DocumentStatus.MovementStatus", "must be one of N, T, A, F, R")
			}
			if !ValidDateTime(sm.DocumentStatus.MovementStatusDate) {
				ps.add(p+".DocumentStatus.MovementStatusDate", "must be a valid xsd:dateTime")
			}
			if _, ok := Find(SourceBillings, sm.DocumentStatus.SourceBilling); !ok {
				ps.add(p+".DocumentStatus.SourceBilling", "must be one of P, I, M")
			}
			if !ValidDate(sm.MovementDate) {
				ps.add(p+".MovementDate", "must be a valid YYYY-MM-DD date")
			}
			if _, ok := Find(MovementTypes, sm.MovementType); !ok {
				ps.add(p+".MovementType", "must be one of GR, GT, GA, GC, GD")
			}
			if !ValidDateTime(sm.SystemEntryDate) {
				ps.add(p+".SystemEntryDate", "must be a valid xsd:dateTime")
			}
			if !ValidDateTime(sm.MovementStartTime) {
				ps.add(p+".MovementStartTime", "must be a valid xsd:dateTime")
			}
			switch {
			case sm.CustomerID != "" && sm.SupplierID != "":
				ps.add(p, "set either CustomerID or SupplierID, not both")
			case sm.CustomerID == "" && sm.SupplierID == "":
				ps.add(p, "either CustomerID or SupplierID is required")
			case sm.CustomerID != "" && !customerIDs[sm.CustomerID]:
				ps.add(p+".CustomerID", "references unknown CustomerID "+sm.CustomerID)
			case sm.SupplierID != "" && !supplierIDs[sm.SupplierID]:
				ps.add(p+".SupplierID", "references unknown SupplierID "+sm.SupplierID)
			}
			if len(sm.Lines) == 0 {
				ps.add(p+".Lines", "at least one Line is required")
			}
			for j, l := range sm.Lines {
				lp := fmt.Sprintf("%s.Lines[%d]", p, j)
				if !productCodes[l.ProductCode] {
					ps.add(lp+".ProductCode", "references unknown ProductCode "+l.ProductCode)
				}
				if !validText(l.ProductDescription, 2, 200) {
					ps.add(lp+".ProductDescription", "must be 2..200 characters")
				}
				checkDec(ps, lp+".Quantity", l.Quantity)
				checkDec(ps, lp+".UnitPrice", l.UnitPrice)
				checkDebitCreditChoice(ps, lp, l.DebitAmount, l.CreditAmount)
				if l.Tax != nil {
					if _, ok := Find(MovementTaxTypes, l.Tax.TaxType); !ok {
						ps.add(lp+".Tax.TaxType", "must be IVA or NS")
					}
					if !reTaxRegion.MatchString(l.Tax.TaxCountryRegion) {
						ps.add(lp+".Tax.TaxCountryRegion", "invalid TaxCountryRegion")
					}
					if _, ok := Find(MovementTaxCodes, l.Tax.TaxCode); !ok {
						ps.add(lp+".Tax.TaxCode", "must be one of RED, INT, NOR, ISE, OUT, NS")
					}
					checkDec(ps, lp+".Tax.TaxPercentage", l.Tax.TaxPercentage)
					t := Tax{TaxPercentage: l.Tax.TaxPercentage}
					checkLineTaxExemptionAsserts(ps, lp, &t, l.TaxExemptionReason, l.TaxExemptionCode)
				} else {
					checkExemptionPair(ps, lp, l.TaxExemptionReason, l.TaxExemptionCode)
				}
			}
			checkDocTotals(ps, p+".DocumentTotals", sm.DocumentTotals.TaxPayable, sm.DocumentTotals.NetTotal, sm.DocumentTotals.GrossTotal, sm.DocumentTotals.Currency)
		}
	}

	if sd.WorkingDocuments != nil {
		wd := sd.WorkingDocuments
		if wd.NumberOfEntries < 0 {
			ps.add("SourceDocuments.WorkingDocuments.NumberOfEntries", "must be >= 0")
		}
		checkDec(ps, "SourceDocuments.WorkingDocuments.TotalDebit", wd.TotalDebit)
		checkDec(ps, "SourceDocuments.WorkingDocuments.TotalCredit", wd.TotalCredit)
		seenDoc := map[string]bool{}
		for i, doc := range wd.WorkDocuments {
			p := fmt.Sprintf("SourceDocuments.WorkingDocuments.WorkDocuments[%d]", i)
			if !ValidDocumentNo(doc.DocumentNumber) {
				ps.add(p+".DocumentNumber", "must match '<Type> <Series>/<Number>'")
			} else if seenDoc[doc.DocumentNumber] {
				ps.add(p+".DocumentNumber", "duplicate DocumentNumber")
			} else {
				seenDoc[doc.DocumentNumber] = true
			}
			if !ValidATCUD(doc.ATCUD) {
				ps.add(p+".ATCUD", "must match '<ValidationCode>-<Seq>'")
			}
			if _, ok := Find(WorkStatuses, doc.DocumentStatus.WorkStatus); !ok {
				ps.add(p+".DocumentStatus.WorkStatus", "must be one of N, A, F")
			}
			if !ValidDateTime(doc.DocumentStatus.WorkStatusDate) {
				ps.add(p+".DocumentStatus.WorkStatusDate", "must be a valid xsd:dateTime")
			}
			if _, ok := Find(SourceBillings, doc.DocumentStatus.SourceBilling); !ok {
				ps.add(p+".DocumentStatus.SourceBilling", "must be one of P, I, M")
			}
			if !ValidDate(doc.WorkDate) {
				ps.add(p+".WorkDate", "must be a valid YYYY-MM-DD date")
			}
			if _, ok := Find(WorkTypes, doc.WorkType); !ok {
				ps.add(p+".WorkType", "invalid WorkType")
			}
			if !ValidDateTime(doc.SystemEntryDate) {
				ps.add(p+".SystemEntryDate", "must be a valid xsd:dateTime")
			}
			if !customerIDs[doc.CustomerID] {
				ps.add(p+".CustomerID", "references unknown CustomerID "+doc.CustomerID)
			}
			if len(doc.Lines) == 0 {
				ps.add(p+".Lines", "at least one Line is required")
			}
			for j, l := range doc.Lines {
				lp := fmt.Sprintf("%s.Lines[%d]", p, j)
				if !productCodes[l.ProductCode] {
					ps.add(lp+".ProductCode", "references unknown ProductCode "+l.ProductCode)
				}
				if !validText(l.ProductDescription, 2, 200) {
					ps.add(lp+".ProductDescription", "must be 2..200 characters")
				}
				checkDec(ps, lp+".Quantity", l.Quantity)
				checkDec(ps, lp+".UnitPrice", l.UnitPrice)
				if !ValidDate(l.TaxPointDate) {
					ps.add(lp+".TaxPointDate", "must be a valid YYYY-MM-DD date")
				}
				checkDebitCreditChoice(ps, lp, l.DebitAmount, l.CreditAmount)
				if l.Tax != nil {
					l.Tax.check(ps, lp+".Tax")
					checkLineTaxExemptionAsserts(ps, lp, l.Tax, l.TaxExemptionReason, l.TaxExemptionCode)
				} else {
					checkExemptionPair(ps, lp, l.TaxExemptionReason, l.TaxExemptionCode)
				}
				checkTaxBaseAsserts(ps, lp, l.TaxBase, l.UnitPrice, l.DebitAmount, l.CreditAmount)
			}
			checkDocTotals(ps, p+".DocumentTotals", doc.DocumentTotals.TaxPayable, doc.DocumentTotals.NetTotal, doc.DocumentTotals.GrossTotal, doc.DocumentTotals.Currency)
		}
	}

	if sd.Payments != nil {
		py := sd.Payments
		if py.NumberOfEntries < 0 {
			ps.add("SourceDocuments.Payments.NumberOfEntries", "must be >= 0")
		}
		checkDec(ps, "SourceDocuments.Payments.TotalDebit", py.TotalDebit)
		checkDec(ps, "SourceDocuments.Payments.TotalCredit", py.TotalCredit)
		seenPay := map[string]bool{}
		for i, pay := range py.Payments {
			p := fmt.Sprintf("SourceDocuments.Payments.Payments[%d]", i)
			if !ValidDocumentNo(pay.PaymentRefNo) {
				ps.add(p+".PaymentRefNo", "must match '<Type> <Series>/<Number>'")
			} else if seenPay[pay.PaymentRefNo] {
				ps.add(p+".PaymentRefNo", "duplicate PaymentRefNo")
			} else {
				seenPay[pay.PaymentRefNo] = true
			}
			if !ValidATCUD(pay.ATCUD) {
				ps.add(p+".ATCUD", "must match '<ValidationCode>-<Seq>'")
			}
			if !ValidDate(pay.TransactionDate) {
				ps.add(p+".TransactionDate", "must be a valid YYYY-MM-DD date")
			}
			if _, ok := Find(PaymentTypes, pay.PaymentType); !ok {
				ps.add(p+".PaymentType", "must be RC or RG")
			}
			if _, ok := Find(PaymentStatuses, pay.DocumentStatus.PaymentStatus); !ok {
				ps.add(p+".DocumentStatus.PaymentStatus", "must be N or A")
			}
			if !ValidDateTime(pay.DocumentStatus.PaymentStatusDate) {
				ps.add(p+".DocumentStatus.PaymentStatusDate", "must be a valid xsd:dateTime")
			}
			if _, ok := Find(SourceBillings, pay.DocumentStatus.SourcePayment); !ok {
				ps.add(p+".DocumentStatus.SourcePayment", "must be one of P, I, M")
			}
			if !ValidDateTime(pay.SystemEntryDate) {
				ps.add(p+".SystemEntryDate", "must be a valid xsd:dateTime")
			}
			if !customerIDs[pay.CustomerID] {
				ps.add(p+".CustomerID", "references unknown CustomerID "+pay.CustomerID)
			}
			if len(pay.Lines) == 0 {
				ps.add(p+".Lines", "at least one Line is required")
			}
			for j, l := range pay.Lines {
				lp := fmt.Sprintf("%s.Lines[%d]", p, j)
				if len(l.SourceDocumentIDs) == 0 {
					ps.add(lp+".SourceDocumentIDs", "at least one SourceDocumentID is required")
				}
				for k, src := range l.SourceDocumentIDs {
					if !validText(src.OriginatingON, 1, 60) {
						ps.add(fmt.Sprintf("%s.SourceDocumentIDs[%d].OriginatingON", lp, k), "must be 1..60 characters")
					}
					if !ValidDate(src.InvoiceDate) {
						ps.add(fmt.Sprintf("%s.SourceDocumentIDs[%d].InvoiceDate", lp, k), "must be a valid YYYY-MM-DD date")
					}
				}
				checkDebitCreditChoice(ps, lp, l.DebitAmount, l.CreditAmount)
				// XSD 1.1 assert: PaymentType == RC requires Tax on every line.
				if pay.PaymentType == "RC" && l.Tax == nil {
					ps.add(lp+".Tax", "required when PaymentType is RC")
				}
				if l.Tax != nil {
					l.Tax.check(ps, lp+".Tax")
					checkLineTaxExemptionAsserts(ps, lp, l.Tax, l.TaxExemptionReason, l.TaxExemptionCode)
				} else {
					checkExemptionPair(ps, lp, l.TaxExemptionReason, l.TaxExemptionCode)
				}
			}
			checkDocTotals(ps, p+".DocumentTotals", pay.DocumentTotals.TaxPayable, pay.DocumentTotals.NetTotal, pay.DocumentTotals.GrossTotal, pay.DocumentTotals.Currency)
			for j, wt := range pay.WithholdingTax {
				wt.check(ps, fmt.Sprintf("%s.WithholdingTax[%d]", p, j))
			}
		}
	}
}

func (t Tax) check(ps *Problems, prefix string) {
	if _, ok := Find(TaxTypes, t.TaxType); !ok {
		ps.add(prefix+".TaxType", "must be one of IVA, IS, NS")
	}
	if !reTaxRegion.MatchString(t.TaxCountryRegion) {
		ps.add(prefix+".TaxCountryRegion", "must be an ISO-2 country code, PT-AC or PT-MA")
	}
	if !validText(t.TaxCode, 1, 10) || !reTaxCode.MatchString(t.TaxCode) {
		ps.add(prefix+".TaxCode", "must be 1..10 valid TaxCode characters")
	}
	checkTaxChoice(ps, prefix, t.TaxPercentage, t.TaxAmount)
}

func (w WithholdingTax) check(ps *Problems, prefix string) {
	if w.WithholdingTaxType != "" {
		if _, ok := Find(WithholdingTaxTypes, w.WithholdingTaxType); !ok {
			ps.add(prefix+".WithholdingTaxType", "must be one of IRS, IRC, IS")
		}
	}
	if w.WithholdingTaxDescription != "" && !validText(w.WithholdingTaxDescription, 1, 60) {
		ps.add(prefix+".WithholdingTaxDescription", "must be at most 60 characters")
	}
	checkDec(ps, prefix+".WithholdingTaxAmount", w.WithholdingTaxAmount)
}

func checkDec(ps *Problems, field, val string) {
	if !ValidDecimal(val) {
		ps.add(field, "must be a non-negative decimal")
	}
}

func checkTaxChoice(ps *Problems, prefix, pct, amt string) {
	switch {
	case pct != "" && amt != "":
		ps.add(prefix, "set either TaxPercentage or TaxAmount, not both")
	case pct == "" && amt == "":
		ps.add(prefix, "either TaxPercentage or TaxAmount is required")
	case pct != "":
		checkDec(ps, prefix+".TaxPercentage", pct)
	case amt != "":
		checkDec(ps, prefix+".TaxAmount", amt)
	}
}

func checkDebitCreditChoice(ps *Problems, prefix, debit, credit string) {
	switch {
	case debit != "" && credit != "":
		ps.add(prefix, "set either DebitAmount or CreditAmount, not both")
	case debit == "" && credit == "":
		ps.add(prefix, "either DebitAmount or CreditAmount is required")
	case debit != "":
		checkDec(ps, prefix+".DebitAmount", debit)
	case credit != "":
		checkDec(ps, prefix+".CreditAmount", credit)
	}
}

func checkExemptionPair(ps *Problems, prefix, reason, code string) {
	if (reason != "" && code == "") || (code != "" && reason == "") {
		ps.add(prefix, "TaxExemptionReason and TaxExemptionCode must either both be set or both be omitted")
	}
	if reason != "" && !validText(reason, 6, 60) {
		ps.add(prefix+".TaxExemptionReason", "must be 6..60 characters")
	}
	if code != "" && !reTaxExemptionCode.MatchString(code) {
		ps.add(prefix+".TaxExemptionCode", "must match (M[0-9]{2})+")
	}
}

func checkLineTaxExemptionAsserts(ps *Problems, prefix string, t *Tax, reason, code string) {
	checkExemptionPair(ps, prefix, reason, code)
	if t == nil {
		return
	}
	zeroTax := (t.TaxPercentage != "" && isZeroDecimal(t.TaxPercentage)) ||
		(t.TaxAmount != "" && isZeroDecimal(t.TaxAmount))
	if zeroTax && reason == "" {
		ps.add(prefix+".TaxExemptionReason", "required when tax is 0")
	}
	if !zeroTax && reason != "" {
		ps.add(prefix+".TaxExemptionReason", "must be omitted when tax is non-zero")
	}
}

func checkTaxBaseAsserts(ps *Problems, prefix, taxBase, unitPrice, debit, credit string) {
	if taxBase == "" {
		return
	}
	checkDec(ps, prefix+".TaxBase", taxBase)
	if !isZeroDecimal(unitPrice) {
		ps.add(prefix+".UnitPrice", "must be 0 when TaxBase is set")
	}
	if debit != "" && !isZeroDecimal(debit) {
		ps.add(prefix+".DebitAmount", "must be 0 when TaxBase is set")
	}
	if credit != "" && !isZeroDecimal(credit) {
		ps.add(prefix+".CreditAmount", "must be 0 when TaxBase is set")
	}
}

func checkDocTotals(ps *Problems, prefix, tax, net, gross string, cur *Currency) {
	checkDec(ps, prefix+".TaxPayable", tax)
	checkDec(ps, prefix+".NetTotal", net)
	checkDec(ps, prefix+".GrossTotal", gross)
	if cur != nil {
		if cur.CurrencyCode == CurrencyEUR || !reCurrencyNonEUR.MatchString(cur.CurrencyCode) {
			ps.add(prefix+".Currency.CurrencyCode", "must be a non-EUR ISO 4217 currency code")
		}
		checkDec(ps, prefix+".Currency.CurrencyAmount", cur.CurrencyAmount)
		checkDec(ps, prefix+".Currency.ExchangeRate", cur.ExchangeRate)
	}
}
