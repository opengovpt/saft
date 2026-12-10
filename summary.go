package saft

import (
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Summary is an exact, rational-arithmetic fiscal and VAT summary of a SAF-T (PT) 1.04_01 AuditFile.
type Summary struct {
	TaxRegistrationNumber string                 `json:"taxRegistrationNumber"`
	CompanyName           string                 `json:"companyName"`
	TaxAccountingBasis    string                 `json:"taxAccountingBasis"`
	FiscalYear            int                    `json:"fiscalYear"`
	StartDate             string                 `json:"startDate"`
	EndDate               string                 `json:"endDate"`
	Customers             int                    `json:"customers"`
	Suppliers             int                    `json:"suppliers"`
	Products              int                    `json:"products"`
	Accounts              int                    `json:"accounts"`
	SalesInvoices         *DocumentSectionReport `json:"salesInvoices,omitempty"`
	MovementOfGoods       int                    `json:"movementOfGoods"`
	WorkingDocuments      *DocumentSectionReport `json:"workingDocuments,omitempty"`
	Payments              *DocumentSectionReport `json:"payments,omitempty"`
	VATBreakdown          []VATSummaryRow        `json:"vatBreakdown"`
	ReconciliationIssues  []Problem              `json:"reconciliationIssues"`
}

// DocumentSectionReport summarizes one commercial section (SalesInvoices, WorkingDocuments, Payments)
// and compares declared header totals against computed totals per Portaria n.º 302/2016.
// TotalNet, TotalTax and TotalGross reflect net economic totals (credit-note debit documents subtract).
type DocumentSectionReport struct {
	DeclaredEntries int            `json:"declaredEntries"`
	ActualEntries   int            `json:"actualEntries"`
	DeclaredDebit   string         `json:"declaredDebit"`
	ComputedDebit   string         `json:"computedDebit"`
	DeclaredCredit  string         `json:"declaredCredit"`
	ComputedCredit  string         `json:"computedCredit"`
	TotalNet        string         `json:"totalNet"`
	TotalTax        string         `json:"totalTax"`
	TotalGross      string         `json:"totalGross"`
	ByType          map[string]int `json:"byType"`
	ByStatus        map[string]int `json:"byStatus"`
}

// VATSummaryRow aggregates taxable bases across active SalesInvoices grouped by region, type, code, and normalized rate.
type VATSummaryRow struct {
	Region     string `json:"region"`
	TaxType    string `json:"taxType"`
	TaxCode    string `json:"taxCode"`
	Rate       string `json:"rate"`
	DebitBase  string `json:"debitBase"`
	CreditBase string `json:"creditBase"`
	NetBase    string `json:"netBase"`
}

// Summarize computes exact fiscal, VAT, and header/document reconciliation totals for af.
// Safe to call with nil (returns an empty Summary).
func Summarize(af *AuditFile) Summary {
	s := Summary{
		VATBreakdown:         []VATSummaryRow{},
		ReconciliationIssues: []Problem{},
	}
	if af == nil {
		return s
	}
	if af.truncated {
		s.ReconciliationIssues = []Problem{{Field: "AuditFile", Message: "SAF-T XML exceeded structural error limit; summary is incomplete"}}
		return s
	}
	s.TaxRegistrationNumber = af.Header.TaxRegistrationNumber
	s.CompanyName = af.Header.CompanyName
	s.TaxAccountingBasis = af.Header.TaxAccountingBasis
	s.FiscalYear = af.Header.FiscalYear
	s.StartDate = af.Header.StartDate
	s.EndDate = af.Header.EndDate
	s.Customers = len(af.MasterFiles.Customers)
	s.Suppliers = len(af.MasterFiles.Suppliers)
	s.Products = len(af.MasterFiles.Products)
	if af.MasterFiles.GeneralLedgerAccounts != nil {
		s.Accounts = len(af.MasterFiles.GeneralLedgerAccounts.Accounts)
	}

	var issues Problems
	if len(af.xmlProblems) > 0 {
		issues.add("AuditFile", "SAF-T XML has structural errors; summary may be incomplete")
	}

	// Reconcile GeneralLedgerEntries header totals against journal transactions.
	if gl := af.GeneralLedgerEntries; gl != nil {
		txCount := 0
		compDebit, compCredit := new(big.Rat), new(big.Rat)
		for _, j := range gl.Journals {
			txCount += len(j.Transactions)
			for i, tx := range j.Transactions {
				txD, txC := new(big.Rat), new(big.Rat)
				for _, dl := range tx.Lines.DebitLines {
					addRat(txD, dl.DebitAmount)
				}
				for _, cl := range tx.Lines.CreditLines {
					addRat(txC, cl.CreditAmount)
				}
				compDebit.Add(compDebit, txD)
				compCredit.Add(compCredit, txC)
				if txD.Cmp(txC) != 0 {
					issues.add(safeDocField("GeneralLedgerEntries.Transaction", tx.TransactionID, i),
						fmt.Sprintf("unbalanced journal entry: debit %s != credit %s", formatRatExact(txD), formatRatExact(txC)))
				}
			}
		}
		if gl.NumberOfEntries != txCount {
			issues.add("GeneralLedgerEntries.NumberOfEntries",
				fmt.Sprintf("declared %d != actual %d transactions", gl.NumberOfEntries, txCount))
		}
		checkRatMatch(&issues, "GeneralLedgerEntries.TotalDebit", gl.TotalDebit, compDebit)
		checkRatMatch(&issues, "GeneralLedgerEntries.TotalCredit", gl.TotalCredit, compCredit)
	}

	if af.SourceDocuments == nil {
		if len(issues) > 0 {
			s.ReconciliationIssues = issues
		}
		return s
	}

	type vatKey struct{ region, taxType, taxCode, rate string }
	type vatAcc struct{ debit, credit *big.Rat }
	vatMap := map[vatKey]*vatAcc{}
	addVAT := func(t Tax, debitStr, creditStr, taxBaseStr, qtyStr string) {
		rate := normalizeRateKey(t)
		k := vatKey{t.TaxCountryRegion, t.TaxType, t.TaxCode, rate}
		acc := vatMap[k]
		if acc == nil {
			acc = &vatAcc{new(big.Rat), new(big.Rat)}
			vatMap[k] = acc
		}
		d := parseRat(debitStr)
		c := parseRat(creditStr)
		tb := lineTaxBaseTotal(taxBaseStr, qtyStr)
		if d != nil && d.Sign() > 0 {
			acc.debit.Add(acc.debit, d)
		} else if c != nil && c.Sign() > 0 {
			acc.credit.Add(acc.credit, c)
		} else if tb != nil && tb.Sign() > 0 {
			// Lines carrying only TaxBase (unitPrice=0, debit/credit=0) contribute Quantity * TaxBase (Portaria 302/2016 4.1.4.19.8).
			if debitStr != "" {
				acc.debit.Add(acc.debit, tb)
			} else {
				acc.credit.Add(acc.credit, tb)
			}
		}
	}

	if si := af.SourceDocuments.SalesInvoices; si != nil {
		rep := &DocumentSectionReport{
			DeclaredEntries: si.NumberOfEntries,
			ActualEntries:   len(si.Invoices),
			DeclaredDebit:   si.TotalDebit,
			DeclaredCredit:  si.TotalCredit,
			ByType:          map[string]int{},
			ByStatus:        map[string]int{},
		}
		compDebit, compCredit := new(big.Rat), new(big.Rat)
		totNet, totTax, totGross := new(big.Rat), new(big.Rat), new(big.Rat)

		for i, inv := range si.Invoices {
			rep.ByType[inv.InvoiceType]++
			st := inv.DocumentStatus.InvoiceStatus
			rep.ByStatus[st]++
			// Portaria n.º 302/2016 fields 4.1.2/4.1.3: exclude status A (Anulado) and F (Faturado).
			if st == "A" || st == "F" {
				continue
			}
			invDebit, invCredit := new(big.Rat), new(big.Rat)
			lineTaxDebit, lineTaxCredit := new(big.Rat), new(big.Rat)
			for _, l := range inv.Lines {
				addRat(invDebit, l.DebitAmount)
				addRat(invCredit, l.CreditAmount)
				addVAT(l.Tax, l.DebitAmount, l.CreditAmount, l.TaxBase, l.Quantity)
				addLineTax(lineTaxDebit, lineTaxCredit, l.Tax, l.DebitAmount, l.CreditAmount, l.TaxBase, l.Quantity)
			}
			compDebit.Add(compDebit, invDebit)
			compCredit.Add(compCredit, invCredit)
			settlementSum := sumSettlements(inv.DocumentTotals.Settlements)
			checkDocumentTotalsWithLines(&issues, safeDocField("SourceDocuments.SalesInvoices", inv.InvoiceNo, i),
				inv.DocumentTotals.NetTotal, inv.DocumentTotals.TaxPayable, inv.DocumentTotals.GrossTotal,
				invDebit, invCredit, lineTaxDebit, lineTaxCredit, len(inv.Lines), settlementSum, true, true)

			// Credit-note / debit-dominant invoices reduce net economic revenue/VAT.
			if invDebit.Cmp(invCredit) > 0 {
				subRat(totNet, inv.DocumentTotals.NetTotal)
				subRat(totTax, inv.DocumentTotals.TaxPayable)
				subRat(totGross, inv.DocumentTotals.GrossTotal)
			} else {
				addRat(totNet, inv.DocumentTotals.NetTotal)
				addRat(totTax, inv.DocumentTotals.TaxPayable)
				addRat(totGross, inv.DocumentTotals.GrossTotal)
			}
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.SalesInvoices = rep
		checkSectionReconciliation(&issues, "SourceDocuments.SalesInvoices", rep, compDebit, compCredit)
	}

	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		s.MovementOfGoods = len(mg.StockMovements)
		totalLines := 0
		qty := new(big.Rat)
		for i, sm := range mg.StockMovements {
			// Portaria n.º 302/2016 field 4.2.1: NumberOfMovementLines INCLUDES all lines (even status 'A').
			totalLines += len(sm.Lines)
			// Field 4.2.2: TotalQuantityIssued excludes ONLY status 'A' (includes 'F', 'N', 'T', 'R').
			if sm.DocumentStatus.MovementStatus == "A" {
				continue
			}
			smDebit, smCredit := new(big.Rat), new(big.Rat)
			lineTaxDebit, lineTaxCredit := new(big.Rat), new(big.Rat)
			hasAmounts, allHaveTax := false, true
			for _, l := range sm.Lines {
				addRat(qty, l.Quantity)
				if l.DebitAmount != "" || l.CreditAmount != "" {
					hasAmounts = true
					addRat(smDebit, l.DebitAmount)
					addRat(smCredit, l.CreditAmount)
				}
				if l.Tax != nil {
					addLineTax(lineTaxDebit, lineTaxCredit, Tax{
						TaxType:          l.Tax.TaxType,
						TaxCountryRegion: l.Tax.TaxCountryRegion,
						TaxCode:          l.Tax.TaxCode,
						TaxPercentage:    l.Tax.TaxPercentage,
					}, l.DebitAmount, l.CreditAmount, "", l.Quantity)
				} else {
					allHaveTax = false
				}
			}
			checkDocumentTotalsWithLines(&issues, safeDocField("SourceDocuments.MovementOfGoods", sm.DocumentNumber, i),
				sm.DocumentTotals.NetTotal, sm.DocumentTotals.TaxPayable, sm.DocumentTotals.GrossTotal,
				smDebit, smCredit, lineTaxDebit, lineTaxCredit, len(sm.Lines), nil, hasAmounts, hasAmounts && allHaveTax)
		}
		if mg.NumberOfMovementLines != totalLines {
			issues.add("SourceDocuments.MovementOfGoods.NumberOfMovementLines",
				fmt.Sprintf("declared %d != computed %d movement lines", mg.NumberOfMovementLines, totalLines))
		}
		checkRatMatch(&issues, "SourceDocuments.MovementOfGoods.TotalQuantityIssued", mg.TotalQuantityIssued, qty)
	}

	if wd := af.SourceDocuments.WorkingDocuments; wd != nil {
		rep := &DocumentSectionReport{
			DeclaredEntries: wd.NumberOfEntries,
			ActualEntries:   len(wd.WorkDocuments),
			DeclaredDebit:   wd.TotalDebit,
			DeclaredCredit:  wd.TotalCredit,
			ByType:          map[string]int{},
			ByStatus:        map[string]int{},
		}
		compDebit, compCredit := new(big.Rat), new(big.Rat)
		totNet, totTax, totGross := new(big.Rat), new(big.Rat), new(big.Rat)
		for i, doc := range wd.WorkDocuments {
			rep.ByType[doc.WorkType]++
			st := doc.DocumentStatus.WorkStatus
			rep.ByStatus[st]++
			// Portaria n.º 302/2016 fields 4.3.2/4.3.3: exclude ONLY status 'A' (status 'F' is included).
			if st == "A" {
				continue
			}
			docDebit, docCredit := new(big.Rat), new(big.Rat)
			lineTaxDebit, lineTaxCredit := new(big.Rat), new(big.Rat)
			allHaveTax := true
			for _, l := range doc.Lines {
				addRat(docDebit, l.DebitAmount)
				addRat(docCredit, l.CreditAmount)
				if l.Tax != nil {
					addLineTax(lineTaxDebit, lineTaxCredit, *l.Tax, l.DebitAmount, l.CreditAmount, l.TaxBase, l.Quantity)
				} else {
					allHaveTax = false
				}
			}
			compDebit.Add(compDebit, docDebit)
			compCredit.Add(compCredit, docCredit)
			checkDocumentTotalsWithLines(&issues, safeDocField("SourceDocuments.WorkingDocuments", doc.DocumentNumber, i),
				doc.DocumentTotals.NetTotal, doc.DocumentTotals.TaxPayable, doc.DocumentTotals.GrossTotal,
				docDebit, docCredit, lineTaxDebit, lineTaxCredit, len(doc.Lines), nil, true, allHaveTax)
			if docDebit.Cmp(docCredit) > 0 {
				subRat(totNet, doc.DocumentTotals.NetTotal)
				subRat(totTax, doc.DocumentTotals.TaxPayable)
				subRat(totGross, doc.DocumentTotals.GrossTotal)
			} else {
				addRat(totNet, doc.DocumentTotals.NetTotal)
				addRat(totTax, doc.DocumentTotals.TaxPayable)
				addRat(totGross, doc.DocumentTotals.GrossTotal)
			}
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.WorkingDocuments = rep
		checkSectionReconciliation(&issues, "SourceDocuments.WorkingDocuments", rep, compDebit, compCredit)
	}

	if py := af.SourceDocuments.Payments; py != nil {
		rep := &DocumentSectionReport{
			DeclaredEntries: py.NumberOfEntries,
			ActualEntries:   len(py.Payments),
			DeclaredDebit:   py.TotalDebit,
			DeclaredCredit:  py.TotalCredit,
			ByType:          map[string]int{},
			ByStatus:        map[string]int{},
		}
		compDebit, compCredit := new(big.Rat), new(big.Rat)
		totNet, totTax, totGross := new(big.Rat), new(big.Rat), new(big.Rat)
		for i, pay := range py.Payments {
			rep.ByType[pay.PaymentType]++
			st := pay.DocumentStatus.PaymentStatus
			rep.ByStatus[st]++
			// Portaria n.º 302/2016 fields 4.4.2/4.4.3: exclude ONLY status 'A'.
			if st == "A" {
				continue
			}
			payDebit, payCredit := new(big.Rat), new(big.Rat)
			lineTaxDebit, lineTaxCredit := new(big.Rat), new(big.Rat)
			allHaveTax := true
			for _, l := range pay.Lines {
				addRat(payDebit, l.DebitAmount)
				addRat(payCredit, l.CreditAmount)
				if l.Tax != nil {
					addLineTax(lineTaxDebit, lineTaxCredit, *l.Tax, l.DebitAmount, l.CreditAmount, "", "")
				} else {
					allHaveTax = false
				}
			}
			compDebit.Add(compDebit, payDebit)
			compCredit.Add(compCredit, payCredit)
			var paySettlement *big.Rat
			if pay.DocumentTotals.Settlement != nil {
				if sr := parseRat(pay.DocumentTotals.Settlement.SettlementAmount); sr != nil && sr.Sign() > 0 {
					paySettlement = sr
				}
			}
			checkDocumentTotalsWithLines(&issues, safeDocField("SourceDocuments.Payments", pay.PaymentRefNo, i),
				pay.DocumentTotals.NetTotal, pay.DocumentTotals.TaxPayable, pay.DocumentTotals.GrossTotal,
				payDebit, payCredit, lineTaxDebit, lineTaxCredit, len(pay.Lines), paySettlement, true, allHaveTax)
			if payDebit.Cmp(payCredit) > 0 {
				subRat(totNet, pay.DocumentTotals.NetTotal)
				subRat(totTax, pay.DocumentTotals.TaxPayable)
				subRat(totGross, pay.DocumentTotals.GrossTotal)
			} else {
				addRat(totNet, pay.DocumentTotals.NetTotal)
				addRat(totTax, pay.DocumentTotals.TaxPayable)
				addRat(totGross, pay.DocumentTotals.GrossTotal)
			}
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.Payments = rep
		checkSectionReconciliation(&issues, "SourceDocuments.Payments", rep, compDebit, compCredit)
	}

	for k, acc := range vatMap {
		net := new(big.Rat).Sub(acc.credit, acc.debit)
		s.VATBreakdown = append(s.VATBreakdown, VATSummaryRow{
			Region:     k.region,
			TaxType:    k.taxType,
			TaxCode:    k.taxCode,
			Rate:       k.rate,
			DebitBase:  formatRat2(acc.debit),
			CreditBase: formatRat2(acc.credit),
			NetBase:    formatRat2(net),
		})
	}
	slices.SortFunc(s.VATBreakdown, func(a, b VATSummaryRow) int {
		if c := strings.Compare(a.Region, b.Region); c != 0 {
			return c
		}
		if c := strings.Compare(a.TaxType, b.TaxType); c != 0 {
			return c
		}
		if c := strings.Compare(a.TaxCode, b.TaxCode); c != 0 {
			return c
		}
		return strings.Compare(a.Rate, b.Rate)
	})
	if len(issues) > 0 {
		s.ReconciliationIssues = issues
	}

	return s
}

func normalizeRateKey(t Tax) string {
	if t.TaxPercentage != "" {
		if r := parseRat(t.TaxPercentage); r != nil {
			return formatRat2(r)
		}
		return t.TaxPercentage
	}
	if r := parseRat(t.TaxAmount); r != nil {
		return "fixed:" + formatRat2(r)
	}
	return "fixed:" + t.TaxAmount
}

func checkSectionReconciliation(issues *Problems, prefix string, rep *DocumentSectionReport, compDebit, compCredit *big.Rat) {
	if rep.DeclaredEntries != rep.ActualEntries {
		issues.add(prefix+".NumberOfEntries",
			fmt.Sprintf("declared %d != actual %d entries", rep.DeclaredEntries, rep.ActualEntries))
	}
	checkRatMatch(issues, prefix+".TotalDebit", rep.DeclaredDebit, compDebit)
	checkRatMatch(issues, prefix+".TotalCredit", rep.DeclaredCredit, compCredit)
}

func checkDocumentTotals(issues *Problems, prefix, netStr, taxStr, grossStr string) {
	net, tax, gross := parseRat(netStr), parseRat(taxStr), parseRat(grossStr)
	if net == nil || tax == nil || gross == nil {
		return
	}
	sum := new(big.Rat).Add(net, tax)
	diff := new(big.Rat).Sub(sum, gross)
	diff.Abs(diff)
	// Allow 0.01 rounding tolerance per Portuguese VAT rounding rules.
	tol := big.NewRat(1, 100)
	if diff.Cmp(tol) > 0 {
		issues.add(prefix+".DocumentTotals",
			fmt.Sprintf("NetTotal (%s) + TaxPayable (%s) = %s != GrossTotal (%s)",
				formatRatExact(net), formatRatExact(tax), formatRatExact(sum), formatRatExact(gross)))
	}
}

func sumSettlements(list []Settlement) *big.Rat {
	total := new(big.Rat)
	for _, st := range list {
		if r := parseRat(st.SettlementAmount); r != nil && r.Sign() > 0 {
			total.Add(total, r)
		}
	}
	if total.Sign() == 0 {
		return nil
	}
	return total
}

func lineTaxBaseTotal(taxBaseStr, qtyStr string) *big.Rat {
	tb := parseRat(taxBaseStr)
	if tb == nil || tb.Sign() <= 0 {
		return nil
	}
	// Portaria n.º 302/2016 field 4.1.4.19.8 defines TaxBase as unit taxable value ("valor tributável unitário").
	if q := parseRat(qtyStr); q != nil && q.Sign() > 0 {
		return new(big.Rat).Mul(tb, q)
	}
	return tb
}

func addLineTax(debitTax, creditTax *big.Rat, t Tax, debitStr, creditStr, taxBaseStr, qtyStr string) {
	var amt *big.Rat
	isDebit := false
	if d := parseRat(debitStr); d != nil && d.Sign() > 0 {
		amt, isDebit = d, true
	} else if c := parseRat(creditStr); c != nil && c.Sign() > 0 {
		amt = c
	} else if tb := lineTaxBaseTotal(taxBaseStr, qtyStr); tb != nil {
		amt = tb
		if debitStr != "" {
			isDebit = true
		}
	}
	var taxVal *big.Rat
	if t.TaxAmount != "" {
		taxVal = parseRat(t.TaxAmount)
	} else if t.TaxPercentage != "" && amt != nil {
		if pct := parseRat(t.TaxPercentage); pct != nil {
			taxVal = new(big.Rat).Mul(amt, pct)
			taxVal.Quo(taxVal, big.NewRat(100, 1))
		}
	}
	if taxVal == nil {
		return
	}
	if isDebit {
		debitTax.Add(debitTax, taxVal)
	} else {
		creditTax.Add(creditTax, taxVal)
	}
}

func checkDocumentTotalsWithLines(issues *Problems, prefix, netStr, taxStr, grossStr string, lineDebit, lineCredit, taxDebit, taxCredit *big.Rat, numLines int, settlementAllowance *big.Rat, checkNet, checkTax bool) {
	checkDocumentTotals(issues, prefix, netStr, taxStr, grossStr)
	net, tax := parseRat(netStr), parseRat(taxStr)
	if numLines <= 0 {
		return
	}
	// Rounding tolerance: up to 0.01 per line; declared header settlement discounts may reduce
	// NetTotal/TaxPayable below the line sum, but never inflate them above the line sum.
	tol := big.NewRat(int64(numLines), 100)
	downTol := tol
	if settlementAllowance != nil && settlementAllowance.Sign() > 0 {
		downTol = new(big.Rat).Add(tol, settlementAllowance)
	}
	if checkNet && net != nil {
		lineNet := new(big.Rat).Sub(lineCredit, lineDebit)
		lineNet.Abs(lineNet)
		minNet := new(big.Rat).Sub(lineNet, downTol)
		maxNet := new(big.Rat).Add(lineNet, tol)
		if net.Cmp(minNet) < 0 || net.Cmp(maxNet) > 0 {
			issues.add(prefix+".DocumentTotals.NetTotal",
				fmt.Sprintf("declared %s != line sum %s", formatRatExact(net), formatRatExact(lineNet)))
		}
	}
	if checkTax && tax != nil {
		lineTax := new(big.Rat).Sub(taxCredit, taxDebit)
		lineTax.Abs(lineTax)
		minTax := new(big.Rat).Sub(lineTax, downTol)
		maxTax := new(big.Rat).Add(lineTax, tol)
		if tax.Cmp(minTax) < 0 || tax.Cmp(maxTax) > 0 {
			issues.add(prefix+".DocumentTotals.TaxPayable",
				fmt.Sprintf("declared %s != computed line tax %s", formatRatExact(tax), formatRatExact(lineTax)))
		}
	}
}

func checkRatMatch(issues *Problems, field, declaredStr string, computed *big.Rat) {
	decl := parseRat(declaredStr)
	if decl == nil || decl.Cmp(computed) == 0 {
		return
	}
	declFmt := formatRat2(decl)
	compFmt := formatRat2(computed)
	if declFmt == compFmt {
		declFmt = formatRatExact(decl)
		compFmt = formatRatExact(computed)
	}
	issues.add(field, fmt.Sprintf("declared %s != computed %s", declFmt, compFmt))
}

// parseRat strictly parses non-negative fixed-point decimals only (no scientific notation,
// fractions or negative signs) to eliminate CPU DoS on crafted inputs like "1e1000000".
func parseRat(s string) *big.Rat {
	s = strings.TrimSpace(s)
	if !ValidDecimal(s) {
		return nil
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil
	}
	return r
}

func addRat(dst *big.Rat, s string) {
	if r := parseRat(s); r != nil {
		dst.Add(dst, r)
	}
}

func subRat(dst *big.Rat, s string) {
	if r := parseRat(s); r != nil {
		dst.Sub(dst, r)
	}
}

func formatRat2(r *big.Rat) string {
	return r.FloatString(2)
}

func formatRatExact(r *big.Rat) string {
	s := r.FloatString(6)
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		s = strings.TrimRight(s, "0")
		if len(s)-dot-1 < 2 {
			s = r.FloatString(2)
		}
	}
	return s
}
