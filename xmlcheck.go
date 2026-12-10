package saft

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxProblems caps accumulated validation problems to prevent OOM on adversarial inputs.
	MaxProblems = 1000
	// maxXMLDepth caps XML nesting depth during structural validation.
	maxXMLDepth = 32
)

type childRule struct {
	name     string
	min      int
	max      int // 0 = unbounded
	typ      string
	choice   int // non-zero groups mutually exclusive siblings
	nonEmpty bool
	nonZero  bool // rejects lexical "0" (e.g. TaxonomyCode)
}

type elemGrammar struct {
	unordered bool // true for <xs:all> (GL Transaction Lines)
	children  []childRule
}

var (
	addressChildren = []childRule{
		{name: "BuildingNumber", min: 0, max: 1, nonEmpty: true},
		{name: "StreetName", min: 0, max: 1, nonEmpty: true},
		{name: "AddressDetail", min: 1, max: 1, nonEmpty: true},
		{name: "City", min: 1, max: 1, nonEmpty: true},
		{name: "PostalCode", min: 1, max: 1, nonEmpty: true},
		{name: "Region", min: 0, max: 1, nonEmpty: true},
		{name: "Country", min: 1, max: 1, nonEmpty: true},
	}

	saftGrammar = map[string]elemGrammar{
		"AuditFile": {children: []childRule{
			{name: "Header", min: 1, max: 1, typ: "Header"},
			{name: "MasterFiles", min: 1, max: 1, typ: "MasterFiles"},
			{name: "GeneralLedgerEntries", min: 0, max: 1, typ: "GeneralLedgerEntries"},
			{name: "SourceDocuments", min: 0, max: 1, typ: "SourceDocuments"},
		}},
		"Header": {children: []childRule{
			{name: "AuditFileVersion", min: 1, max: 1, nonEmpty: true},
			{name: "CompanyID", min: 1, max: 1, nonEmpty: true},
			{name: "TaxRegistrationNumber", min: 1, max: 1, nonEmpty: true},
			{name: "TaxAccountingBasis", min: 1, max: 1, nonEmpty: true},
			{name: "CompanyName", min: 1, max: 1, nonEmpty: true},
			{name: "BusinessName", min: 0, max: 1, nonEmpty: true},
			{name: "CompanyAddress", min: 1, max: 1, typ: "Address"},
			{name: "FiscalYear", min: 1, max: 1, nonEmpty: true},
			{name: "StartDate", min: 1, max: 1, nonEmpty: true},
			{name: "EndDate", min: 1, max: 1, nonEmpty: true},
			{name: "CurrencyCode", min: 1, max: 1, nonEmpty: true},
			{name: "DateCreated", min: 1, max: 1, nonEmpty: true},
			{name: "TaxEntity", min: 1, max: 1, nonEmpty: true},
			{name: "ProductCompanyTaxID", min: 1, max: 1, nonEmpty: true},
			{name: "SoftwareCertificateNumber", min: 1, max: 1, nonEmpty: true},
			{name: "ProductID", min: 1, max: 1, nonEmpty: true},
			{name: "ProductVersion", min: 1, max: 1, nonEmpty: true},
			{name: "HeaderComment", min: 0, max: 1, nonEmpty: true},
			{name: "Telephone", min: 0, max: 1, nonEmpty: true},
			{name: "Fax", min: 0, max: 1, nonEmpty: true},
			{name: "Email", min: 0, max: 1, nonEmpty: true},
			{name: "Website", min: 0, max: 1, nonEmpty: true},
		}},
		"Address": {children: addressChildren},
		"MasterFiles": {children: []childRule{
			{name: "GeneralLedgerAccounts", min: 0, max: 1, typ: "GeneralLedgerAccounts"},
			{name: "Customer", min: 0, max: 0, typ: "Customer"},
			{name: "Supplier", min: 0, max: 0, typ: "Supplier"},
			{name: "Product", min: 0, max: 0, typ: "Product"},
			{name: "TaxTable", min: 0, max: 1, typ: "TaxTable"},
		}},
		"GeneralLedgerAccounts": {children: []childRule{
			{name: "TaxonomyReference", min: 1, max: 1, nonEmpty: true},
			{name: "Account", min: 1, max: 0, typ: "Account"},
		}},
		"Account": {children: []childRule{
			{name: "AccountID", min: 1, max: 1, nonEmpty: true},
			{name: "AccountDescription", min: 1, max: 1, nonEmpty: true},
			{name: "OpeningDebitBalance", min: 1, max: 1, nonEmpty: true},
			{name: "OpeningCreditBalance", min: 1, max: 1, nonEmpty: true},
			{name: "ClosingDebitBalance", min: 1, max: 1, nonEmpty: true},
			{name: "ClosingCreditBalance", min: 1, max: 1, nonEmpty: true},
			{name: "GroupingCategory", min: 1, max: 1, nonEmpty: true},
			{name: "GroupingCode", min: 0, max: 1, nonEmpty: true},
			{name: "TaxonomyCode", min: 0, max: 1, nonEmpty: true, nonZero: true},
		}},
		"Customer": {children: []childRule{
			{name: "CustomerID", min: 1, max: 1, nonEmpty: true},
			{name: "AccountID", min: 1, max: 1, nonEmpty: true},
			{name: "CustomerTaxID", min: 1, max: 1, nonEmpty: true},
			{name: "CompanyName", min: 1, max: 1, nonEmpty: true},
			{name: "Contact", min: 0, max: 1, nonEmpty: true},
			{name: "BillingAddress", min: 1, max: 1, typ: "Address"},
			{name: "ShipToAddress", min: 0, max: 0, typ: "Address"},
			{name: "Telephone", min: 0, max: 1, nonEmpty: true},
			{name: "Fax", min: 0, max: 1, nonEmpty: true},
			{name: "Email", min: 0, max: 1, nonEmpty: true},
			{name: "Website", min: 0, max: 1, nonEmpty: true},
			{name: "SelfBillingIndicator", min: 1, max: 1, nonEmpty: true},
		}},
		"Supplier": {children: []childRule{
			{name: "SupplierID", min: 1, max: 1, nonEmpty: true},
			{name: "AccountID", min: 1, max: 1, nonEmpty: true},
			{name: "SupplierTaxID", min: 1, max: 1, nonEmpty: true},
			{name: "CompanyName", min: 1, max: 1, nonEmpty: true},
			{name: "Contact", min: 0, max: 1, nonEmpty: true},
			{name: "BillingAddress", min: 1, max: 1, typ: "Address"},
			{name: "ShipFromAddress", min: 0, max: 0, typ: "Address"},
			{name: "Telephone", min: 0, max: 1, nonEmpty: true},
			{name: "Fax", min: 0, max: 1, nonEmpty: true},
			{name: "Email", min: 0, max: 1, nonEmpty: true},
			{name: "Website", min: 0, max: 1, nonEmpty: true},
			{name: "SelfBillingIndicator", min: 1, max: 1, nonEmpty: true},
		}},
		"Product": {children: []childRule{
			{name: "ProductType", min: 1, max: 1, nonEmpty: true},
			{name: "ProductCode", min: 1, max: 1, nonEmpty: true},
			{name: "ProductGroup", min: 0, max: 1, nonEmpty: true},
			{name: "ProductDescription", min: 1, max: 1, nonEmpty: true},
			{name: "ProductNumberCode", min: 1, max: 1, nonEmpty: true},
			{name: "CustomsDetails", min: 0, max: 1, typ: "CustomsDetails"},
		}},
		"CustomsDetails": {children: []childRule{
			{name: "CNCode", min: 0, max: 0, nonEmpty: true},
			{name: "UNNumber", min: 0, max: 0, nonEmpty: true},
		}},
		"TaxTable": {children: []childRule{
			{name: "TaxTableEntry", min: 1, max: 0, typ: "TaxTableEntry"},
		}},
		"TaxTableEntry": {children: []childRule{
			{name: "TaxType", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCountryRegion", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCode", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "TaxExpirationDate", min: 0, max: 1, nonEmpty: true},
			{name: "TaxPercentage", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "TaxAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
		}},
		"GeneralLedgerEntries": {children: []childRule{
			{name: "NumberOfEntries", min: 1, max: 1, nonEmpty: true},
			{name: "TotalDebit", min: 1, max: 1, nonEmpty: true},
			{name: "TotalCredit", min: 1, max: 1, nonEmpty: true},
			{name: "Journal", min: 0, max: 0, typ: "Journal"},
		}},
		"Journal": {children: []childRule{
			{name: "JournalID", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "Transaction", min: 0, max: 0, typ: "Transaction"},
		}},
		"Transaction": {children: []childRule{
			{name: "TransactionID", min: 1, max: 1, nonEmpty: true},
			{name: "Period", min: 1, max: 1, nonEmpty: true},
			{name: "TransactionDate", min: 1, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "DocArchivalNumber", min: 1, max: 1, nonEmpty: true},
			{name: "TransactionType", min: 1, max: 1, nonEmpty: true},
			{name: "GLPostingDate", min: 1, max: 1, nonEmpty: true},
			{name: "CustomerID", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "SupplierID", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "Lines", min: 1, max: 1, typ: "TransactionLines"},
		}},
		"TransactionLines": {unordered: true, children: []childRule{
			{name: "DebitLine", min: 1, max: 0, typ: "DebitLine"},
			{name: "CreditLine", min: 1, max: 0, typ: "CreditLine"},
		}},
		"DebitLine": {children: []childRule{
			{name: "RecordID", min: 1, max: 1, nonEmpty: true},
			{name: "AccountID", min: 1, max: 1, nonEmpty: true},
			{name: "SourceDocumentID", min: 0, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "DebitAmount", min: 1, max: 1, nonEmpty: true},
		}},
		"CreditLine": {children: []childRule{
			{name: "RecordID", min: 1, max: 1, nonEmpty: true},
			{name: "AccountID", min: 1, max: 1, nonEmpty: true},
			{name: "SourceDocumentID", min: 0, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "CreditAmount", min: 1, max: 1, nonEmpty: true},
		}},
		"SourceDocuments": {children: []childRule{
			{name: "SalesInvoices", min: 0, max: 1, typ: "SalesInvoices"},
			{name: "MovementOfGoods", min: 0, max: 1, typ: "MovementOfGoods"},
			{name: "WorkingDocuments", min: 0, max: 1, typ: "WorkingDocuments"},
			{name: "Payments", min: 0, max: 1, typ: "Payments"},
		}},
		"SalesInvoices": {children: []childRule{
			{name: "NumberOfEntries", min: 1, max: 1, nonEmpty: true},
			{name: "TotalDebit", min: 1, max: 1, nonEmpty: true},
			{name: "TotalCredit", min: 1, max: 1, nonEmpty: true},
			{name: "Invoice", min: 0, max: 0, typ: "Invoice"},
		}},
		"Invoice": {children: []childRule{
			{name: "InvoiceNo", min: 1, max: 1, nonEmpty: true},
			{name: "ATCUD", min: 1, max: 1, nonEmpty: true},
			{name: "DocumentStatus", min: 1, max: 1, typ: "InvoiceStatus"},
			{name: "Hash", min: 1, max: 1, nonEmpty: true},
			{name: "HashControl", min: 1, max: 1, nonEmpty: true},
			{name: "Period", min: 0, max: 1, nonEmpty: true, nonZero: true},
			{name: "InvoiceDate", min: 1, max: 1, nonEmpty: true},
			{name: "InvoiceType", min: 1, max: 1, nonEmpty: true},
			{name: "SpecialRegimes", min: 1, max: 1, typ: "SpecialRegimes"},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "EACCode", min: 0, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "TransactionID", min: 0, max: 1, nonEmpty: true},
			{name: "CustomerID", min: 1, max: 1, nonEmpty: true},
			{name: "ShipTo", min: 0, max: 1, typ: "ShippingPoint"},
			{name: "ShipFrom", min: 0, max: 1, typ: "ShippingPoint"},
			{name: "MovementEndTime", min: 0, max: 1, nonEmpty: true},
			{name: "MovementStartTime", min: 0, max: 1, nonEmpty: true},
			{name: "Line", min: 1, max: 0, typ: "InvoiceLine"},
			{name: "DocumentTotals", min: 1, max: 1, typ: "InvoiceTotals"},
			{name: "WithholdingTax", min: 0, max: 0, typ: "WithholdingTax"},
		}},
		"InvoiceStatus": {children: []childRule{
			{name: "InvoiceStatus", min: 1, max: 1, nonEmpty: true},
			{name: "InvoiceStatusDate", min: 1, max: 1, nonEmpty: true},
			{name: "Reason", min: 0, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "SourceBilling", min: 1, max: 1, nonEmpty: true},
		}},
		"SpecialRegimes": {children: []childRule{
			{name: "SelfBillingIndicator", min: 1, max: 1, nonEmpty: true},
			{name: "CashVATSchemeIndicator", min: 1, max: 1, nonEmpty: true},
			{name: "ThirdPartiesBillingIndicator", min: 1, max: 1, nonEmpty: true},
		}},
		"ShippingPoint": {children: []childRule{
			{name: "DeliveryID", min: 0, max: 0, nonEmpty: true},
			{name: "DeliveryDate", min: 0, max: 1, nonEmpty: true},
			{name: "WarehouseID", min: 0, max: 0, nonEmpty: true},
			{name: "LocationID", min: 0, max: 0, nonEmpty: true},
			{name: "Address", min: 0, max: 1, typ: "Address"},
		}},
		"OrderReferences": {children: []childRule{
			{name: "OriginatingON", min: 0, max: 1, nonEmpty: true},
			{name: "OrderDate", min: 0, max: 1, nonEmpty: true},
		}},
		"References": {children: []childRule{
			{name: "Reference", min: 0, max: 1, nonEmpty: true},
			{name: "Reason", min: 0, max: 1, nonEmpty: true},
		}},
		"ProductSerialNumber": {children: []childRule{
			{name: "SerialNumber", min: 1, max: 0, nonEmpty: true},
		}},
		"CustomsInformation": {children: []childRule{
			{name: "ARCNo", min: 0, max: 0, nonEmpty: true},
			{name: "IECAmount", min: 0, max: 1, nonEmpty: true},
		}},
		"Tax": {children: []childRule{
			{name: "TaxType", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCountryRegion", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCode", min: 1, max: 1, nonEmpty: true},
			{name: "TaxPercentage", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "TaxAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
		}},
		"MovementTax": {children: []childRule{
			{name: "TaxType", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCountryRegion", min: 1, max: 1, nonEmpty: true},
			{name: "TaxCode", min: 1, max: 1, nonEmpty: true},
			{name: "TaxPercentage", min: 1, max: 1, nonEmpty: true},
		}},
		"InvoiceLine": {children: []childRule{
			{name: "LineNumber", min: 1, max: 1, nonEmpty: true},
			{name: "OrderReferences", min: 0, max: 0, typ: "OrderReferences"},
			{name: "ProductCode", min: 1, max: 1, nonEmpty: true},
			{name: "ProductDescription", min: 1, max: 1, nonEmpty: true},
			{name: "Quantity", min: 1, max: 1, nonEmpty: true},
			{name: "UnitOfMeasure", min: 1, max: 1, nonEmpty: true},
			{name: "UnitPrice", min: 1, max: 1, nonEmpty: true},
			{name: "TaxBase", min: 0, max: 1, nonEmpty: true},
			{name: "TaxPointDate", min: 1, max: 1, nonEmpty: true},
			{name: "References", min: 0, max: 0, typ: "References"},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "ProductSerialNumber", min: 0, max: 1, typ: "ProductSerialNumber"},
			{name: "DebitAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "CreditAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "Tax", min: 1, max: 1, typ: "Tax"},
			{name: "TaxExemptionReason", min: 0, max: 1, nonEmpty: true},
			{name: "TaxExemptionCode", min: 0, max: 1, nonEmpty: true},
			{name: "SettlementAmount", min: 0, max: 1, nonEmpty: true},
			{name: "CustomsInformation", min: 0, max: 1, typ: "CustomsInformation"},
		}},
		"InvoiceTotals": {children: []childRule{
			{name: "TaxPayable", min: 1, max: 1, nonEmpty: true},
			{name: "NetTotal", min: 1, max: 1, nonEmpty: true},
			{name: "GrossTotal", min: 1, max: 1, nonEmpty: true},
			{name: "Currency", min: 0, max: 1, typ: "Currency"},
			{name: "Settlement", min: 0, max: 0, typ: "Settlement"},
			{name: "Payment", min: 0, max: 0, typ: "PaymentMethod"},
		}},
		"Currency": {children: []childRule{
			{name: "CurrencyCode", min: 1, max: 1, nonEmpty: true},
			{name: "CurrencyAmount", min: 1, max: 1, nonEmpty: true},
			{name: "ExchangeRate", min: 1, max: 1, nonEmpty: true},
		}},
		"Settlement": {children: []childRule{
			{name: "SettlementDiscount", min: 0, max: 1, nonEmpty: true},
			{name: "SettlementAmount", min: 0, max: 1, nonEmpty: true},
			{name: "SettlementDate", min: 0, max: 1, nonEmpty: true},
			{name: "PaymentTerms", min: 0, max: 1, nonEmpty: true},
		}},
		"PaymentMethod": {children: []childRule{
			{name: "PaymentMechanism", min: 0, max: 1, nonEmpty: true},
			{name: "PaymentAmount", min: 1, max: 1, nonEmpty: true},
			{name: "PaymentDate", min: 1, max: 1, nonEmpty: true},
		}},
		"WithholdingTax": {children: []childRule{
			{name: "WithholdingTaxType", min: 0, max: 1, nonEmpty: true},
			{name: "WithholdingTaxDescription", min: 0, max: 1, nonEmpty: true},
			{name: "WithholdingTaxAmount", min: 1, max: 1, nonEmpty: true},
		}},
		"MovementOfGoods": {children: []childRule{
			{name: "NumberOfMovementLines", min: 1, max: 1, nonEmpty: true},
			{name: "TotalQuantityIssued", min: 1, max: 1, nonEmpty: true},
			{name: "StockMovement", min: 0, max: 0, typ: "StockMovement"},
		}},
		"StockMovement": {children: []childRule{
			{name: "DocumentNumber", min: 1, max: 1, nonEmpty: true},
			{name: "ATCUD", min: 1, max: 1, nonEmpty: true},
			{name: "DocumentStatus", min: 1, max: 1, typ: "MovementStatus"},
			{name: "Hash", min: 1, max: 1, nonEmpty: true},
			{name: "HashControl", min: 1, max: 1, nonEmpty: true},
			{name: "Period", min: 0, max: 1, nonEmpty: true, nonZero: true},
			{name: "MovementDate", min: 1, max: 1, nonEmpty: true},
			{name: "MovementType", min: 1, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "TransactionID", min: 0, max: 1, nonEmpty: true},
			{name: "CustomerID", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "SupplierID", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "EACCode", min: 0, max: 1, nonEmpty: true},
			{name: "MovementComments", min: 0, max: 1, nonEmpty: true},
			{name: "ShipTo", min: 0, max: 1, typ: "ShippingPoint"},
			{name: "ShipFrom", min: 0, max: 1, typ: "ShippingPoint"},
			{name: "MovementEndTime", min: 0, max: 1, nonEmpty: true},
			{name: "MovementStartTime", min: 1, max: 1, nonEmpty: true},
			{name: "ATDocCodeID", min: 0, max: 1, nonEmpty: true},
			{name: "Line", min: 1, max: 0, typ: "MovementLine"},
			{name: "DocumentTotals", min: 1, max: 1, typ: "DocumentTotals"},
		}},
		"MovementStatus": {children: []childRule{
			{name: "MovementStatus", min: 1, max: 1, nonEmpty: true},
			{name: "MovementStatusDate", min: 1, max: 1, nonEmpty: true},
			{name: "Reason", min: 0, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "SourceBilling", min: 1, max: 1, nonEmpty: true},
		}},
		"MovementLine": {children: []childRule{
			{name: "LineNumber", min: 1, max: 1, nonEmpty: true},
			{name: "OrderReferences", min: 0, max: 0, typ: "OrderReferences"},
			{name: "ProductCode", min: 1, max: 1, nonEmpty: true},
			{name: "ProductDescription", min: 1, max: 1, nonEmpty: true},
			{name: "Quantity", min: 1, max: 1, nonEmpty: true},
			{name: "UnitOfMeasure", min: 1, max: 1, nonEmpty: true},
			{name: "UnitPrice", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "ProductSerialNumber", min: 0, max: 1, typ: "ProductSerialNumber"},
			{name: "DebitAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "CreditAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "Tax", min: 0, max: 1, typ: "MovementTax"},
			{name: "TaxExemptionReason", min: 0, max: 1, nonEmpty: true},
			{name: "TaxExemptionCode", min: 0, max: 1, nonEmpty: true},
			{name: "SettlementAmount", min: 0, max: 1, nonEmpty: true},
			{name: "CustomsInformation", min: 0, max: 1, typ: "CustomsInformation"},
		}},
		"DocumentTotals": {children: []childRule{
			{name: "TaxPayable", min: 1, max: 1, nonEmpty: true},
			{name: "NetTotal", min: 1, max: 1, nonEmpty: true},
			{name: "GrossTotal", min: 1, max: 1, nonEmpty: true},
			{name: "Currency", min: 0, max: 1, typ: "Currency"},
		}},
		"WorkingDocuments": {children: []childRule{
			{name: "NumberOfEntries", min: 1, max: 1, nonEmpty: true},
			{name: "TotalDebit", min: 1, max: 1, nonEmpty: true},
			{name: "TotalCredit", min: 1, max: 1, nonEmpty: true},
			{name: "WorkDocument", min: 0, max: 0, typ: "WorkDocument"},
		}},
		"WorkDocument": {children: []childRule{
			{name: "DocumentNumber", min: 1, max: 1, nonEmpty: true},
			{name: "ATCUD", min: 1, max: 1, nonEmpty: true},
			{name: "DocumentStatus", min: 1, max: 1, typ: "WorkStatus"},
			{name: "Hash", min: 1, max: 1, nonEmpty: true},
			{name: "HashControl", min: 1, max: 1, nonEmpty: true},
			{name: "Period", min: 0, max: 1, nonEmpty: true, nonZero: true},
			{name: "WorkDate", min: 1, max: 1, nonEmpty: true},
			{name: "WorkType", min: 1, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "EACCode", min: 0, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "TransactionID", min: 0, max: 1, nonEmpty: true},
			{name: "CustomerID", min: 1, max: 1, nonEmpty: true},
			{name: "Line", min: 1, max: 0, typ: "WorkLine"},
			{name: "DocumentTotals", min: 1, max: 1, typ: "DocumentTotals"},
		}},
		"WorkStatus": {children: []childRule{
			{name: "WorkStatus", min: 1, max: 1, nonEmpty: true},
			{name: "WorkStatusDate", min: 1, max: 1, nonEmpty: true},
			{name: "Reason", min: 0, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "SourceBilling", min: 1, max: 1, nonEmpty: true},
		}},
		"WorkLine": {children: []childRule{
			{name: "LineNumber", min: 1, max: 1, nonEmpty: true},
			{name: "OrderReferences", min: 0, max: 0, typ: "OrderReferences"},
			{name: "ProductCode", min: 1, max: 1, nonEmpty: true},
			{name: "ProductDescription", min: 1, max: 1, nonEmpty: true},
			{name: "Quantity", min: 1, max: 1, nonEmpty: true},
			{name: "UnitOfMeasure", min: 1, max: 1, nonEmpty: true},
			{name: "UnitPrice", min: 1, max: 1, nonEmpty: true},
			{name: "TaxBase", min: 0, max: 1, nonEmpty: true},
			{name: "TaxPointDate", min: 1, max: 1, nonEmpty: true},
			{name: "References", min: 0, max: 0, typ: "References"},
			{name: "Description", min: 1, max: 1, nonEmpty: true},
			{name: "ProductSerialNumber", min: 0, max: 1, typ: "ProductSerialNumber"},
			{name: "DebitAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "CreditAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "Tax", min: 0, max: 1, typ: "Tax"},
			{name: "TaxExemptionReason", min: 0, max: 1, nonEmpty: true},
			{name: "TaxExemptionCode", min: 0, max: 1, nonEmpty: true},
			{name: "SettlementAmount", min: 0, max: 1, nonEmpty: true},
			{name: "CustomsInformation", min: 0, max: 1, typ: "CustomsInformation"},
		}},
		"Payments": {children: []childRule{
			{name: "NumberOfEntries", min: 1, max: 1, nonEmpty: true},
			{name: "TotalDebit", min: 1, max: 1, nonEmpty: true},
			{name: "TotalCredit", min: 1, max: 1, nonEmpty: true},
			{name: "Payment", min: 0, max: 0, typ: "Payment"},
		}},
		"Payment": {children: []childRule{
			{name: "PaymentRefNo", min: 1, max: 1, nonEmpty: true},
			{name: "ATCUD", min: 1, max: 1, nonEmpty: true},
			{name: "Period", min: 0, max: 1, nonEmpty: true, nonZero: true},
			{name: "TransactionID", min: 0, max: 1, nonEmpty: true},
			{name: "TransactionDate", min: 1, max: 1, nonEmpty: true},
			{name: "PaymentType", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 0, max: 1, nonEmpty: true},
			{name: "SystemID", min: 0, max: 1, nonEmpty: true},
			{name: "DocumentStatus", min: 1, max: 1, typ: "PaymentStatus"},
			{name: "PaymentMethod", min: 0, max: 0, typ: "PaymentMethod"},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "SystemEntryDate", min: 1, max: 1, nonEmpty: true},
			{name: "CustomerID", min: 1, max: 1, nonEmpty: true},
			{name: "Line", min: 1, max: 0, typ: "PaymentLine"},
			{name: "DocumentTotals", min: 1, max: 1, typ: "PaymentTotals"},
			{name: "WithholdingTax", min: 0, max: 0, typ: "WithholdingTax"},
		}},
		"PaymentStatus": {children: []childRule{
			{name: "PaymentStatus", min: 1, max: 1, nonEmpty: true},
			{name: "PaymentStatusDate", min: 1, max: 1, nonEmpty: true},
			{name: "Reason", min: 0, max: 1, nonEmpty: true},
			{name: "SourceID", min: 1, max: 1, nonEmpty: true},
			{name: "SourcePayment", min: 1, max: 1, nonEmpty: true},
		}},
		"PaymentLine": {children: []childRule{
			{name: "LineNumber", min: 1, max: 1, nonEmpty: true},
			{name: "SourceDocumentID", min: 1, max: 0, typ: "SourceDocumentID"},
			{name: "SettlementAmount", min: 0, max: 1, nonEmpty: true},
			{name: "DebitAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "CreditAmount", min: 0, max: 1, choice: 1, nonEmpty: true},
			{name: "Tax", min: 0, max: 1, typ: "Tax"},
			{name: "TaxExemptionReason", min: 0, max: 1, nonEmpty: true},
			{name: "TaxExemptionCode", min: 0, max: 1, nonEmpty: true},
		}},
		"SourceDocumentID": {children: []childRule{
			{name: "OriginatingON", min: 1, max: 1, nonEmpty: true},
			{name: "InvoiceDate", min: 1, max: 1, nonEmpty: true},
			{name: "Description", min: 0, max: 1, nonEmpty: true},
		}},
		"PaymentTotals": {children: []childRule{
			{name: "TaxPayable", min: 1, max: 1, nonEmpty: true},
			{name: "NetTotal", min: 1, max: 1, nonEmpty: true},
			{name: "GrossTotal", min: 1, max: 1, nonEmpty: true},
			{name: "Settlement", min: 0, max: 1, typ: "PaymentSettlement"},
			{name: "Currency", min: 0, max: 1, typ: "Currency"},
		}},
		"PaymentSettlement": {children: []childRule{
			{name: "SettlementAmount", min: 1, max: 1, nonEmpty: true},
		}},
	}
)

type xmlFrame struct {
	path     string
	grammar  elemGrammar
	leafRule *childRule
	lastIdx  int
	counts   []int
	textBuf  strings.Builder
	hasChild bool
	unknown  bool
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func trimXMLBytes(b []byte) []byte {
	start := 0
	for start < len(b) && isXMLSpace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isXMLSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func trimXMLString(s string) string {
	start := 0
	for start < len(s) && isXMLSpace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isXMLSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

// skipSubtree skips an unknown or leaf-child XML subtree in O(1) memory while still enforcing
// maxXMLDepth and honoring ctx cancellation.
func skipSubtree(ctx context.Context, dec *xml.Decoder, baseDepth int) error {
	depth := baseDepth
	tokCount := 0
	for {
		tokCount++
		if tokCount&4095 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		tok, err := dec.Token()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("malformed XML syntax")
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxXMLDepth {
				return fmt.Errorf("XML nesting depth exceeds limit (%d)", maxXMLDepth)
			}
		case xml.EndElement:
			depth--
			if depth < baseDepth {
				return nil
			}
		}
	}
}

func isZeroIntText(s string) bool {
	s = trimXMLString(s)
	if s == "" {
		return false
	}
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

const xsiNamespace = "http://www.w3.org/2001/XMLSchema-instance"

func checkDisallowedAttrs(ps *Problems, path string, attrs []xml.Attr) {
	for _, a := range attrs {
		if (a.Name.Space == "" && a.Name.Local == "xmlns") || a.Name.Space == "xmlns" {
			continue
		}
		if a.Name.Space == xsiNamespace && (a.Name.Local == "schemaLocation" || a.Name.Local == "noNamespaceSchemaLocation") {
			continue
		}
		ps.add(path, "unexpected XML attribute")
		return
	}
}

// validateXMLStructureContext checks namespace, disallowed attributes, element ordering,
// minOccurs/maxOccurs, non-empty leaf values, element-only text, nesting depth, DOCTYPE,
// and trailing tokens after </AuditFile>, while honoring ctx cancellation.
func validateXMLStructureContext(ctx context.Context, raw []byte) (Problems, error) {
	dec := xml.NewDecoder(ctxReader{ctx: ctx, r: bytes.NewReader(raw)})
	dec.CharsetReader = charsetReader

	var ps Problems
	var stack []xmlFrame
	var sawRoot, closedRoot bool
	tokCount := 0

	for {
		tokCount++
		if tokCount&4095 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if strings.Contains(err.Error(), "unsupported XML charset") || strings.Contains(err.Error(), "unsupported charset") {
				return nil, errors.New("unsupported XML character encoding")
			}
			return nil, errors.New("malformed XML syntax")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if closedRoot {
				ps.add("AuditFile", "unexpected element after closing </AuditFile>")
				return ps, nil
			}
			if !sawRoot {
				sawRoot = true
				if t.Name.Local != "AuditFile" {
					ps.add("AuditFile", "root element must be AuditFile")
					return ps, nil
				}
				if t.Name.Space != Namespace {
					ps.add("AuditFile", "root namespace must be "+Namespace)
				}
				checkDisallowedAttrs(&ps, "AuditFile", t.Attr)
				g := saftGrammar["AuditFile"]
				stack = append(stack, xmlFrame{
					path:    "AuditFile",
					grammar: g,
					lastIdx: -1,
					counts:  make([]int, len(g.children)),
				})
				continue
			}

			if len(stack) >= maxXMLDepth {
				return nil, fmt.Errorf("XML exceeded maximum nesting depth (%d)", maxXMLDepth)
			}
			parent := &stack[len(stack)-1]
			parent.hasChild = true

			// Skip unknown subtrees or children of leaf elements in O(n) streaming time and O(1) memory
			// while still enforcing maxXMLDepth and ctx cancellation (without echoing attacker tag names).
			if parent.leafRule != nil {
				ps.add(parent.path, "unexpected child element inside leaf element")
				if err := skipSubtree(ctx, dec, len(stack)+1); err != nil {
					return nil, err
				}
				continue
			}

			// Find matching child rule.
			idx := -1
			for i := range parent.grammar.children {
				if parent.grammar.children[i].name == t.Name.Local {
					idx = i
					break
				}
			}
			if idx < 0 {
				ps.add(parent.path, "unknown child element")
				if err := skipSubtree(ctx, dec, len(stack)+1); err != nil {
					return nil, err
				}
				continue
			}

			if t.Name.Space != Namespace {
				ps.add(parent.path+"."+t.Name.Local, "element must be in namespace "+Namespace)
			}

			rule := &parent.grammar.children[idx]
			if !parent.grammar.unordered && idx < parent.lastIdx {
				// ShippingPoint allows interleaved WarehouseID/LocationID pairs ONLY before Address (index 4) per XSD line 933.
				isShip := strings.HasSuffix(parent.path, ".ShipTo") || strings.HasSuffix(parent.path, ".ShipFrom")
				if !(isShip && (rule.name == "WarehouseID" || rule.name == "LocationID") && parent.lastIdx <= 3) {
					ps.add(parent.path+"."+t.Name.Local, "element out of XSD sequence order")
				}
			}
			if idx > parent.lastIdx {
				parent.lastIdx = idx
			}
			parent.counts[idx]++
			if rule.max > 0 && parent.counts[idx] > rule.max {
				ps.add(parent.path+"."+t.Name.Local, "duplicate element")
			}

			childPath := parent.path + "." + t.Name.Local
			if rule.max == 0 {
				childPath = fmt.Sprintf("%s.%s[%d]", parent.path, t.Name.Local, parent.counts[idx]-1)
			}
			checkDisallowedAttrs(&ps, childPath, t.Attr)
			if rule.typ != "" {
				g := saftGrammar[rule.typ]
				stack = append(stack, xmlFrame{
					path:    childPath,
					grammar: g,
					lastIdx: -1,
					counts:  make([]int, len(g.children)),
				})
			} else {
				stack = append(stack, xmlFrame{
					path:     childPath,
					leafRule: rule,
				})
			}

		case xml.CharData:
			if closedRoot {
				if len(trimXMLBytes(t)) != 0 {
					ps.add("AuditFile", "unexpected trailing content after closing </AuditFile>")
					return ps, nil
				}
				continue
			}
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.leafRule != nil {
					if top.textBuf.Len() < 1024 {
						top.textBuf.Write(t)
					}
				} else if len(trimXMLBytes(t)) != 0 {
					ps.add(top.path, "unexpected character data inside element-only container")
				}
			}

		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := &stack[len(stack)-1]
			if f.leafRule != nil && !f.hasChild {
				val := f.textBuf.String()
				if f.leafRule.nonEmpty && val == "" {
					ps.add(f.path, "empty element is not allowed")
				}
				if f.leafRule.nonZero {
					if trimXMLString(val) != strings.TrimSpace(val) {
						ps.add(f.path, "invalid non-XML whitespace in integer element")
					} else if isZeroIntText(val) {
						ps.add(f.path, "value 0 is not allowed")
					}
				}
			} else if f.leafRule == nil {
				// Verify all required children were present and choice exclusivity.
				choiceCounts := map[int]int{}
				for i, rule := range f.grammar.children {
					if rule.min > 0 && f.counts[i] < rule.min {
						ps.add(f.path+"."+rule.name, "missing required element")
					}
					if rule.choice != 0 && f.counts[i] > 0 {
						choiceCounts[rule.choice]++
					}
				}
				for ch, n := range choiceCounts {
					if n > 1 {
						ps.add(f.path, fmt.Sprintf("mutually exclusive choice group %d has %d elements", ch, n))
					}
				}
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				closedRoot = true
			}

		case xml.Directive, xml.ProcInst:
			// Allow XML declaration/comments/PI before root, forbid DTD DOCTYPE (XXE / entity defense).
			if dir, ok := tok.(xml.Directive); ok {
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(dir))), "DOCTYPE") {
					return nil, errors.New("XML DOCTYPE declarations are refused")
				}
			}
		}
		if len(ps) > MaxProblems {
			return ps, nil
		}
	}

	if !sawRoot {
		return nil, errors.New("empty XML document")
	}
	return ps, nil
}
