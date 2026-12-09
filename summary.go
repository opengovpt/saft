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
// and compares declared header totals against the sum of active documents (excluding status A and F).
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

// VATSummaryRow aggregates taxable bases across active SalesInvoices grouped by region, code, and rate.
type VATSummaryRow struct {
	Region     string `json:"region"`
	TaxType    string `json:"taxType"`
	TaxCode    string `json:"taxCode"`
	Rate       string `json:"rate"`
	DebitBase  string `json:"debitBase"`
	CreditBase string `json:"creditBase"`
	NetBase    string `json:"netBase"`
}

// Summarize computes exact fiscal, VAT, and header-reconciliation totals for af.
func Summarize(af *AuditFile) Summary {
	s := Summary{
		TaxRegistrationNumber: af.Header.TaxRegistrationNumber,
		CompanyName:           af.Header.CompanyName,
		TaxAccountingBasis:    af.Header.TaxAccountingBasis,
		FiscalYear:            af.Header.FiscalYear,
		StartDate:             af.Header.StartDate,
		EndDate:               af.Header.EndDate,
		Customers:             len(af.MasterFiles.Customers),
		Suppliers:             len(af.MasterFiles.Suppliers),
		Products:              len(af.MasterFiles.Products),
		VATBreakdown:          []VATSummaryRow{},
		ReconciliationIssues:  []Problem{},
	}
	if af.MasterFiles.GeneralLedgerAccounts != nil {
		s.Accounts = len(af.MasterFiles.GeneralLedgerAccounts.Accounts)
	}
	if af.SourceDocuments == nil {
		return s
	}

	type vatKey struct{ region, taxType, taxCode, rate string }
	type vatAcc struct{ debit, credit *big.Rat }
	vatMap := map[vatKey]*vatAcc{}
	addVAT := func(t Tax, debitStr, creditStr string) {
		rate := t.TaxPercentage
		if rate == "" {
			rate = "fixed:" + t.TaxAmount
		}
		k := vatKey{t.TaxCountryRegion, t.TaxType, t.TaxCode, rate}
		acc := vatMap[k]
		if acc == nil {
			acc = &vatAcc{new(big.Rat), new(big.Rat)}
			vatMap[k] = acc
		}
		if d := parseRat(debitStr); d != nil {
			acc.debit.Add(acc.debit, d)
		}
		if c := parseRat(creditStr); c != nil {
			acc.credit.Add(acc.credit, c)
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

		for _, inv := range si.Invoices {
			rep.ByType[inv.InvoiceType]++
			st := inv.DocumentStatus.InvoiceStatus
			rep.ByStatus[st]++
			// Portaria 302/2016: TotalDebit / TotalCredit exclude documents with status A (Anulado) or F (Faturado).
			if st == "A" || st == "F" {
				continue
			}
			for _, l := range inv.Lines {
				if d := parseRat(l.DebitAmount); d != nil {
					compDebit.Add(compDebit, d)
				}
				if c := parseRat(l.CreditAmount); c != nil {
					compCredit.Add(compCredit, c)
				}
				addVAT(l.Tax, l.DebitAmount, l.CreditAmount)
			}
			addRat(totNet, inv.DocumentTotals.NetTotal)
			addRat(totTax, inv.DocumentTotals.TaxPayable)
			addRat(totGross, inv.DocumentTotals.GrossTotal)
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.SalesInvoices = rep
		checkSectionReconciliation(&s.ReconciliationIssues, "SourceDocuments.SalesInvoices", rep, compDebit, compCredit)
	}

	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		s.MovementOfGoods = len(mg.StockMovements)
		lines := 0
		qty := new(big.Rat)
		for _, sm := range mg.StockMovements {
			st := sm.DocumentStatus.MovementStatus
			if st == "A" || st == "F" {
				continue
			}
			lines += len(sm.Lines)
			for _, l := range sm.Lines {
				addRat(qty, l.Quantity)
			}
		}
		if mg.NumberOfMovementLines != lines {
			s.ReconciliationIssues = append(s.ReconciliationIssues, Problem{
				Field:   "SourceDocuments.MovementOfGoods.NumberOfMovementLines",
				Message: fmt.Sprintf("declared %d != computed %d active movement lines", mg.NumberOfMovementLines, lines),
			})
		}
		if declQty := parseRat(mg.TotalQuantityIssued); declQty != nil && declQty.Cmp(qty) != 0 {
			s.ReconciliationIssues = append(s.ReconciliationIssues, Problem{
				Field:   "SourceDocuments.MovementOfGoods.TotalQuantityIssued",
				Message: fmt.Sprintf("declared %s != computed %s", mg.TotalQuantityIssued, formatRat2(qty)),
			})
		}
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
		for _, doc := range wd.WorkDocuments {
			rep.ByType[doc.WorkType]++
			st := doc.DocumentStatus.WorkStatus
			rep.ByStatus[st]++
			if st == "A" || st == "F" {
				continue
			}
			for _, l := range doc.Lines {
				addRat(compDebit, l.DebitAmount)
				addRat(compCredit, l.CreditAmount)
			}
			addRat(totNet, doc.DocumentTotals.NetTotal)
			addRat(totTax, doc.DocumentTotals.TaxPayable)
			addRat(totGross, doc.DocumentTotals.GrossTotal)
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.WorkingDocuments = rep
		checkSectionReconciliation(&s.ReconciliationIssues, "SourceDocuments.WorkingDocuments", rep, compDebit, compCredit)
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
		for _, pay := range py.Payments {
			rep.ByType[pay.PaymentType]++
			st := pay.DocumentStatus.PaymentStatus
			rep.ByStatus[st]++
			if st == "A" {
				continue
			}
			for _, l := range pay.Lines {
				addRat(compDebit, l.DebitAmount)
				addRat(compCredit, l.CreditAmount)
			}
			addRat(totNet, pay.DocumentTotals.NetTotal)
			addRat(totTax, pay.DocumentTotals.TaxPayable)
			addRat(totGross, pay.DocumentTotals.GrossTotal)
		}
		rep.ComputedDebit = formatRat2(compDebit)
		rep.ComputedCredit = formatRat2(compCredit)
		rep.TotalNet = formatRat2(totNet)
		rep.TotalTax = formatRat2(totTax)
		rep.TotalGross = formatRat2(totGross)
		s.Payments = rep
		checkSectionReconciliation(&s.ReconciliationIssues, "SourceDocuments.Payments", rep, compDebit, compCredit)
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

	return s
}

func checkSectionReconciliation(issues *[]Problem, prefix string, rep *DocumentSectionReport, compDebit, compCredit *big.Rat) {
	if rep.DeclaredEntries != rep.ActualEntries {
		*issues = append(*issues, Problem{
			Field:   prefix + ".NumberOfEntries",
			Message: fmt.Sprintf("declared %d != actual %d entries", rep.DeclaredEntries, rep.ActualEntries),
		})
	}
	if d := parseRat(rep.DeclaredDebit); d != nil && d.Cmp(compDebit) != 0 {
		*issues = append(*issues, Problem{
			Field:   prefix + ".TotalDebit",
			Message: fmt.Sprintf("declared %s != computed %s", rep.DeclaredDebit, rep.ComputedDebit),
		})
	}
	if c := parseRat(rep.DeclaredCredit); c != nil && c.Cmp(compCredit) != 0 {
		*issues = append(*issues, Problem{
			Field:   prefix + ".TotalCredit",
			Message: fmt.Sprintf("declared %s != computed %s", rep.DeclaredCredit, rep.ComputedCredit),
		})
	}
}

func parseRat(s string) *big.Rat {
	if s == "" {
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

func formatRat2(r *big.Rat) string {
	return r.FloatString(2)
}
