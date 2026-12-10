package saft

import "encoding/xml"

// AuditFile is the root element of a SAF-T (PT) 1.04_01 XML document.
type AuditFile struct {
	XMLName              xml.Name              `xml:"AuditFile" json:"-"`
	Xmlns                string                `xml:"xmlns,attr,omitempty" json:"-"`
	Header               Header                `xml:"Header" json:"header"`
	MasterFiles          MasterFiles           `xml:"MasterFiles" json:"masterFiles"`
	GeneralLedgerEntries *GeneralLedgerEntries `xml:"GeneralLedgerEntries,omitempty" json:"generalLedgerEntries,omitempty"`
	SourceDocuments      *SourceDocuments      `xml:"SourceDocuments,omitempty" json:"sourceDocuments,omitempty"`
	xmlProblems          Problems
	truncated            bool
}

// Header is AuditFile.Header.
type Header struct {
	AuditFileVersion          string  `xml:"AuditFileVersion" json:"auditFileVersion"`
	CompanyID                 string  `xml:"CompanyID" json:"companyID"`
	TaxRegistrationNumber     string  `xml:"TaxRegistrationNumber" json:"taxRegistrationNumber"`
	TaxAccountingBasis        string  `xml:"TaxAccountingBasis" json:"taxAccountingBasis"`
	CompanyName               string  `xml:"CompanyName" json:"companyName"`
	BusinessName              string  `xml:"BusinessName,omitempty" json:"businessName,omitempty"`
	CompanyAddress            Address `xml:"CompanyAddress" json:"companyAddress"`
	FiscalYear                int     `xml:"FiscalYear" json:"fiscalYear"`
	StartDate                 string  `xml:"StartDate" json:"startDate"`
	EndDate                   string  `xml:"EndDate" json:"endDate"`
	CurrencyCode              string  `xml:"CurrencyCode" json:"currencyCode"`
	DateCreated               string  `xml:"DateCreated" json:"dateCreated"`
	TaxEntity                 string  `xml:"TaxEntity" json:"taxEntity"`
	ProductCompanyTaxID       string  `xml:"ProductCompanyTaxID" json:"productCompanyTaxID"`
	SoftwareCertificateNumber int     `xml:"SoftwareCertificateNumber" json:"softwareCertificateNumber"`
	ProductID                 string  `xml:"ProductID" json:"productID"`
	ProductVersion            string  `xml:"ProductVersion" json:"productVersion"`
	HeaderComment             string  `xml:"HeaderComment,omitempty" json:"headerComment,omitempty"`
	Telephone                 string  `xml:"Telephone,omitempty" json:"telephone,omitempty"`
	Fax                       string  `xml:"Fax,omitempty" json:"fax,omitempty"`
	Email                     string  `xml:"Email,omitempty" json:"email,omitempty"`
	Website                   string  `xml:"Website,omitempty" json:"website,omitempty"`
}

// Address is AddressStructure / CustomerAddressStructure.
type Address struct {
	BuildingNumber string `xml:"BuildingNumber,omitempty" json:"buildingNumber,omitempty"`
	StreetName     string `xml:"StreetName,omitempty" json:"streetName,omitempty"`
	AddressDetail  string `xml:"AddressDetail" json:"addressDetail"`
	City           string `xml:"City" json:"city"`
	PostalCode     string `xml:"PostalCode" json:"postalCode"`
	Region         string `xml:"Region,omitempty" json:"region,omitempty"`
	Country        string `xml:"Country" json:"country"`
}

// MasterFiles is AuditFile.MasterFiles.
type MasterFiles struct {
	GeneralLedgerAccounts *GeneralLedgerAccounts `xml:"GeneralLedgerAccounts,omitempty" json:"generalLedgerAccounts,omitempty"`
	Customers             []Customer             `xml:"Customer,omitempty" json:"customers,omitempty"`
	Suppliers             []Supplier             `xml:"Supplier,omitempty" json:"suppliers,omitempty"`
	Products              []Product              `xml:"Product,omitempty" json:"products,omitempty"`
	TaxTable              *TaxTable              `xml:"TaxTable,omitempty" json:"taxTable,omitempty"`
}

// GeneralLedgerAccounts is MasterFiles.GeneralLedgerAccounts.
type GeneralLedgerAccounts struct {
	TaxonomyReference string    `xml:"TaxonomyReference" json:"taxonomyReference"`
	Accounts          []Account `xml:"Account" json:"accounts"`
}

// Account is one entry in MasterFiles.GeneralLedgerAccounts.
type Account struct {
	AccountID            string `xml:"AccountID" json:"accountID"`
	AccountDescription   string `xml:"AccountDescription" json:"accountDescription"`
	OpeningDebitBalance  string `xml:"OpeningDebitBalance" json:"openingDebitBalance"`
	OpeningCreditBalance string `xml:"OpeningCreditBalance" json:"openingCreditBalance"`
	ClosingDebitBalance  string `xml:"ClosingDebitBalance" json:"closingDebitBalance"`
	ClosingCreditBalance string `xml:"ClosingCreditBalance" json:"closingCreditBalance"`
	GroupingCategory     string `xml:"GroupingCategory" json:"groupingCategory"`
	GroupingCode         string `xml:"GroupingCode,omitempty" json:"groupingCode,omitempty"`
	TaxonomyCode         int    `xml:"TaxonomyCode,omitempty" json:"taxonomyCode,omitempty"`
}

// Customer is MasterFiles.Customer.
type Customer struct {
	CustomerID           string    `xml:"CustomerID" json:"customerID"`
	AccountID            string    `xml:"AccountID" json:"accountID"`
	CustomerTaxID        string    `xml:"CustomerTaxID" json:"customerTaxID"`
	CompanyName          string    `xml:"CompanyName" json:"companyName"`
	Contact              string    `xml:"Contact,omitempty" json:"contact,omitempty"`
	BillingAddress       Address   `xml:"BillingAddress" json:"billingAddress"`
	ShipToAddresses      []Address `xml:"ShipToAddress,omitempty" json:"shipToAddresses,omitempty"`
	Telephone            string    `xml:"Telephone,omitempty" json:"telephone,omitempty"`
	Fax                  string    `xml:"Fax,omitempty" json:"fax,omitempty"`
	Email                string    `xml:"Email,omitempty" json:"email,omitempty"`
	Website              string    `xml:"Website,omitempty" json:"website,omitempty"`
	SelfBillingIndicator int       `xml:"SelfBillingIndicator" json:"selfBillingIndicator"`
}

// Supplier is MasterFiles.Supplier.
type Supplier struct {
	SupplierID           string    `xml:"SupplierID" json:"supplierID"`
	AccountID            string    `xml:"AccountID" json:"accountID"`
	SupplierTaxID        string    `xml:"SupplierTaxID" json:"supplierTaxID"`
	CompanyName          string    `xml:"CompanyName" json:"companyName"`
	Contact              string    `xml:"Contact,omitempty" json:"contact,omitempty"`
	BillingAddress       Address   `xml:"BillingAddress" json:"billingAddress"`
	ShipFromAddresses    []Address `xml:"ShipFromAddress,omitempty" json:"shipFromAddresses,omitempty"`
	Telephone            string    `xml:"Telephone,omitempty" json:"telephone,omitempty"`
	Fax                  string    `xml:"Fax,omitempty" json:"fax,omitempty"`
	Email                string    `xml:"Email,omitempty" json:"email,omitempty"`
	Website              string    `xml:"Website,omitempty" json:"website,omitempty"`
	SelfBillingIndicator int       `xml:"SelfBillingIndicator" json:"selfBillingIndicator"`
}

// Product is MasterFiles.Product.
type Product struct {
	ProductType        string          `xml:"ProductType" json:"productType"`
	ProductCode        string          `xml:"ProductCode" json:"productCode"`
	ProductGroup       string          `xml:"ProductGroup,omitempty" json:"productGroup,omitempty"`
	ProductDescription string          `xml:"ProductDescription" json:"productDescription"`
	ProductNumberCode  string          `xml:"ProductNumberCode" json:"productNumberCode"`
	CustomsDetails     *CustomsDetails `xml:"CustomsDetails,omitempty" json:"customsDetails,omitempty"`
}

// CustomsDetails is Product.CustomsDetails.
type CustomsDetails struct {
	CNCodes   []string `xml:"CNCode,omitempty" json:"cnCodes,omitempty"`
	UNNumbers []string `xml:"UNNumber,omitempty" json:"unNumbers,omitempty"`
}

// TaxTable is MasterFiles.TaxTable.
type TaxTable struct {
	Entries []TaxTableEntry `xml:"TaxTableEntry" json:"entries"`
}

// TaxTableEntry is one tax rate in MasterFiles.TaxTable.
// Exactly one of TaxPercentage or TaxAmount must be set.
type TaxTableEntry struct {
	TaxType           string `xml:"TaxType" json:"taxType"`
	TaxCountryRegion  string `xml:"TaxCountryRegion" json:"taxCountryRegion"`
	TaxCode           string `xml:"TaxCode" json:"taxCode"`
	Description       string `xml:"Description" json:"description"`
	TaxExpirationDate string `xml:"TaxExpirationDate,omitempty" json:"taxExpirationDate,omitempty"`
	TaxPercentage     string `xml:"TaxPercentage,omitempty" json:"taxPercentage,omitempty"`
	TaxAmount         string `xml:"TaxAmount,omitempty" json:"taxAmount,omitempty"`
}

// GeneralLedgerEntries is AuditFile.GeneralLedgerEntries.
type GeneralLedgerEntries struct {
	NumberOfEntries int       `xml:"NumberOfEntries" json:"numberOfEntries"`
	TotalDebit      string    `xml:"TotalDebit" json:"totalDebit"`
	TotalCredit     string    `xml:"TotalCredit" json:"totalCredit"`
	Journals        []Journal `xml:"Journal,omitempty" json:"journals,omitempty"`
}

// Journal is GeneralLedgerEntries.Journal.
type Journal struct {
	JournalID    string        `xml:"JournalID" json:"journalID"`
	Description  string        `xml:"Description" json:"description"`
	Transactions []Transaction `xml:"Transaction,omitempty" json:"transactions,omitempty"`
}

// Transaction is Journal.Transaction.
type Transaction struct {
	TransactionID     string           `xml:"TransactionID" json:"transactionID"`
	Period            int              `xml:"Period" json:"period"`
	TransactionDate   string           `xml:"TransactionDate" json:"transactionDate"`
	SourceID          string           `xml:"SourceID" json:"sourceID"`
	Description       string           `xml:"Description" json:"description"`
	DocArchivalNumber string           `xml:"DocArchivalNumber" json:"docArchivalNumber"`
	TransactionType   string           `xml:"TransactionType" json:"transactionType"`
	GLPostingDate     string           `xml:"GLPostingDate" json:"glPostingDate"`
	CustomerID        string           `xml:"CustomerID,omitempty" json:"customerID,omitempty"`
	SupplierID        string           `xml:"SupplierID,omitempty" json:"supplierID,omitempty"`
	Lines             TransactionLines `xml:"Lines" json:"lines"`
}

// TransactionLines holds the DebitLine and CreditLine entries of a GL Transaction.
type TransactionLines struct {
	DebitLines  []DebitLine  `xml:"DebitLine" json:"debitLines"`
	CreditLines []CreditLine `xml:"CreditLine" json:"creditLines"`
}

// DebitLine is Transaction.Lines.DebitLine.
type DebitLine struct {
	RecordID         string `xml:"RecordID" json:"recordID"`
	AccountID        string `xml:"AccountID" json:"accountID"`
	SourceDocumentID string `xml:"SourceDocumentID,omitempty" json:"sourceDocumentID,omitempty"`
	SystemEntryDate  string `xml:"SystemEntryDate" json:"systemEntryDate"`
	Description      string `xml:"Description" json:"description"`
	DebitAmount      string `xml:"DebitAmount" json:"debitAmount"`
}

// CreditLine is Transaction.Lines.CreditLine.
type CreditLine struct {
	RecordID         string `xml:"RecordID" json:"recordID"`
	AccountID        string `xml:"AccountID" json:"accountID"`
	SourceDocumentID string `xml:"SourceDocumentID,omitempty" json:"sourceDocumentID,omitempty"`
	SystemEntryDate  string `xml:"SystemEntryDate" json:"systemEntryDate"`
	Description      string `xml:"Description" json:"description"`
	CreditAmount     string `xml:"CreditAmount" json:"creditAmount"`
}

// SourceDocuments is AuditFile.SourceDocuments.
type SourceDocuments struct {
	SalesInvoices    *SalesInvoices    `xml:"SalesInvoices,omitempty" json:"salesInvoices,omitempty"`
	MovementOfGoods  *MovementOfGoods  `xml:"MovementOfGoods,omitempty" json:"movementOfGoods,omitempty"`
	WorkingDocuments *WorkingDocuments `xml:"WorkingDocuments,omitempty" json:"workingDocuments,omitempty"`
	Payments         *Payments         `xml:"Payments,omitempty" json:"payments,omitempty"`
}

// ---- Supporting commercial structures ----

type SpecialRegimes struct {
	SelfBillingIndicator         int `xml:"SelfBillingIndicator" json:"selfBillingIndicator"`
	CashVATSchemeIndicator       int `xml:"CashVATSchemeIndicator" json:"cashVATSchemeIndicator"`
	ThirdPartiesBillingIndicator int `xml:"ThirdPartiesBillingIndicator" json:"thirdPartiesBillingIndicator"`
}

type ShippingPoint struct {
	DeliveryIDs  []string `xml:"DeliveryID,omitempty" json:"deliveryIDs,omitempty"`
	DeliveryDate string   `xml:"DeliveryDate,omitempty" json:"deliveryDate,omitempty"`
	WarehouseID  string   `xml:"WarehouseID,omitempty" json:"warehouseID,omitempty"`
	LocationID   string   `xml:"LocationID,omitempty" json:"locationID,omitempty"`
	Address      *Address `xml:"Address,omitempty" json:"address,omitempty"`
}

type OrderReference struct {
	OriginatingON string `xml:"OriginatingON,omitempty" json:"originatingON,omitempty"`
	OrderDate     string `xml:"OrderDate,omitempty" json:"orderDate,omitempty"`
}

type Reference struct {
	Reference string `xml:"Reference,omitempty" json:"reference,omitempty"`
	Reason    string `xml:"Reason,omitempty" json:"reason,omitempty"`
}

type ProductSerialNumber struct {
	SerialNumbers []string `xml:"SerialNumber" json:"serialNumbers"`
}

type CustomsInformation struct {
	ARCNos    []string `xml:"ARCNo,omitempty" json:"arcNos,omitempty"`
	IECAmount string   `xml:"IECAmount,omitempty" json:"iecAmount,omitempty"`
}

// Tax is Tax / PaymentTax. Exactly one of TaxPercentage or TaxAmount must be set.
type Tax struct {
	TaxType          string `xml:"TaxType" json:"taxType"`
	TaxCountryRegion string `xml:"TaxCountryRegion" json:"taxCountryRegion"`
	TaxCode          string `xml:"TaxCode" json:"taxCode"`
	TaxPercentage    string `xml:"TaxPercentage,omitempty" json:"taxPercentage,omitempty"`
	TaxAmount        string `xml:"TaxAmount,omitempty" json:"taxAmount,omitempty"`
}

// MovementTax is MovementOfGoods.StockMovement.Line.Tax.
type MovementTax struct {
	TaxType          string `xml:"TaxType" json:"taxType"`
	TaxCountryRegion string `xml:"TaxCountryRegion" json:"taxCountryRegion"`
	TaxCode          string `xml:"TaxCode" json:"taxCode"`
	TaxPercentage    string `xml:"TaxPercentage" json:"taxPercentage"`
}

type Currency struct {
	CurrencyCode   string `xml:"CurrencyCode" json:"currencyCode"`
	CurrencyAmount string `xml:"CurrencyAmount" json:"currencyAmount"`
	ExchangeRate   string `xml:"ExchangeRate" json:"exchangeRate"`
}

type Settlement struct {
	SettlementDiscount string `xml:"SettlementDiscount,omitempty" json:"settlementDiscount,omitempty"`
	SettlementAmount   string `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	SettlementDate     string `xml:"SettlementDate,omitempty" json:"settlementDate,omitempty"`
	PaymentTerms       string `xml:"PaymentTerms,omitempty" json:"paymentTerms,omitempty"`
}

type PaymentMethod struct {
	PaymentMechanism string `xml:"PaymentMechanism,omitempty" json:"paymentMechanism,omitempty"`
	PaymentAmount    string `xml:"PaymentAmount" json:"paymentAmount"`
	PaymentDate      string `xml:"PaymentDate" json:"paymentDate"`
}

type WithholdingTax struct {
	WithholdingTaxType        string `xml:"WithholdingTaxType,omitempty" json:"withholdingTaxType,omitempty"`
	WithholdingTaxDescription string `xml:"WithholdingTaxDescription,omitempty" json:"withholdingTaxDescription,omitempty"`
	WithholdingTaxAmount      string `xml:"WithholdingTaxAmount" json:"withholdingTaxAmount"`
}

// ---- 4.1 SalesInvoices ----

type SalesInvoices struct {
	NumberOfEntries int       `xml:"NumberOfEntries" json:"numberOfEntries"`
	TotalDebit      string    `xml:"TotalDebit" json:"totalDebit"`
	TotalCredit     string    `xml:"TotalCredit" json:"totalCredit"`
	Invoices        []Invoice `xml:"Invoice,omitempty" json:"invoices,omitempty"`
}

type InvoiceStatus struct {
	InvoiceStatus     string `xml:"InvoiceStatus" json:"invoiceStatus"`
	InvoiceStatusDate string `xml:"InvoiceStatusDate" json:"invoiceStatusDate"`
	Reason            string `xml:"Reason,omitempty" json:"reason,omitempty"`
	SourceID          string `xml:"SourceID" json:"sourceID"`
	SourceBilling     string `xml:"SourceBilling" json:"sourceBilling"`
}

type Invoice struct {
	InvoiceNo         string           `xml:"InvoiceNo" json:"invoiceNo"`
	ATCUD             string           `xml:"ATCUD" json:"atcud"`
	DocumentStatus    InvoiceStatus    `xml:"DocumentStatus" json:"documentStatus"`
	Hash              string           `xml:"Hash" json:"hash"`
	HashControl       string           `xml:"HashControl" json:"hashControl"`
	Period            int              `xml:"Period,omitempty" json:"period,omitempty"`
	InvoiceDate       string           `xml:"InvoiceDate" json:"invoiceDate"`
	InvoiceType       string           `xml:"InvoiceType" json:"invoiceType"`
	SpecialRegimes    SpecialRegimes   `xml:"SpecialRegimes" json:"specialRegimes"`
	SourceID          string           `xml:"SourceID" json:"sourceID"`
	EACCode           string           `xml:"EACCode,omitempty" json:"eacCode,omitempty"`
	SystemEntryDate   string           `xml:"SystemEntryDate" json:"systemEntryDate"`
	TransactionID     string           `xml:"TransactionID,omitempty" json:"transactionID,omitempty"`
	CustomerID        string           `xml:"CustomerID" json:"customerID"`
	ShipTo            *ShippingPoint   `xml:"ShipTo,omitempty" json:"shipTo,omitempty"`
	ShipFrom          *ShippingPoint   `xml:"ShipFrom,omitempty" json:"shipFrom,omitempty"`
	MovementEndTime   string           `xml:"MovementEndTime,omitempty" json:"movementEndTime,omitempty"`
	MovementStartTime string           `xml:"MovementStartTime,omitempty" json:"movementStartTime,omitempty"`
	Lines             []InvoiceLine    `xml:"Line" json:"lines"`
	DocumentTotals    InvoiceTotals    `xml:"DocumentTotals" json:"documentTotals"`
	WithholdingTax    []WithholdingTax `xml:"WithholdingTax,omitempty" json:"withholdingTax,omitempty"`
}

type InvoiceLine struct {
	LineNumber          int                  `xml:"LineNumber" json:"lineNumber"`
	OrderReferences     []OrderReference     `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	ProductCode         string               `xml:"ProductCode" json:"productCode"`
	ProductDescription  string               `xml:"ProductDescription" json:"productDescription"`
	Quantity            string               `xml:"Quantity" json:"quantity"`
	UnitOfMeasure       string               `xml:"UnitOfMeasure" json:"unitOfMeasure"`
	UnitPrice           string               `xml:"UnitPrice" json:"unitPrice"`
	TaxBase             string               `xml:"TaxBase,omitempty" json:"taxBase,omitempty"`
	TaxPointDate        string               `xml:"TaxPointDate" json:"taxPointDate"`
	References          []Reference          `xml:"References,omitempty" json:"references,omitempty"`
	Description         string               `xml:"Description" json:"description"`
	ProductSerialNumber *ProductSerialNumber `xml:"ProductSerialNumber,omitempty" json:"productSerialNumber,omitempty"`
	DebitAmount         string               `xml:"DebitAmount,omitempty" json:"debitAmount,omitempty"`
	CreditAmount        string               `xml:"CreditAmount,omitempty" json:"creditAmount,omitempty"`
	Tax                 Tax                  `xml:"Tax" json:"tax"`
	TaxExemptionReason  string               `xml:"TaxExemptionReason,omitempty" json:"taxExemptionReason,omitempty"`
	TaxExemptionCode    string               `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
	SettlementAmount    string               `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	CustomsInformation  *CustomsInformation  `xml:"CustomsInformation,omitempty" json:"customsInformation,omitempty"`
}

type InvoiceTotals struct {
	TaxPayable  string          `xml:"TaxPayable" json:"taxPayable"`
	NetTotal    string          `xml:"NetTotal" json:"netTotal"`
	GrossTotal  string          `xml:"GrossTotal" json:"grossTotal"`
	Currency    *Currency       `xml:"Currency,omitempty" json:"currency,omitempty"`
	Settlements []Settlement    `xml:"Settlement,omitempty" json:"settlements,omitempty"`
	Payments    []PaymentMethod `xml:"Payment,omitempty" json:"payments,omitempty"`
}

// ---- 4.2 MovementOfGoods ----

type MovementOfGoods struct {
	NumberOfMovementLines int             `xml:"NumberOfMovementLines" json:"numberOfMovementLines"`
	TotalQuantityIssued   string          `xml:"TotalQuantityIssued" json:"totalQuantityIssued"`
	StockMovements        []StockMovement `xml:"StockMovement,omitempty" json:"stockMovements,omitempty"`
}

type MovementStatus struct {
	MovementStatus     string `xml:"MovementStatus" json:"movementStatus"`
	MovementStatusDate string `xml:"MovementStatusDate" json:"movementStatusDate"`
	Reason             string `xml:"Reason,omitempty" json:"reason,omitempty"`
	SourceID           string `xml:"SourceID" json:"sourceID"`
	SourceBilling      string `xml:"SourceBilling" json:"sourceBilling"`
}

type StockMovement struct {
	DocumentNumber    string         `xml:"DocumentNumber" json:"documentNumber"`
	ATCUD             string         `xml:"ATCUD" json:"atcud"`
	DocumentStatus    MovementStatus `xml:"DocumentStatus" json:"documentStatus"`
	Hash              string         `xml:"Hash" json:"hash"`
	HashControl       string         `xml:"HashControl" json:"hashControl"`
	Period            int            `xml:"Period,omitempty" json:"period,omitempty"`
	MovementDate      string         `xml:"MovementDate" json:"movementDate"`
	MovementType      string         `xml:"MovementType" json:"movementType"`
	SystemEntryDate   string         `xml:"SystemEntryDate" json:"systemEntryDate"`
	TransactionID     string         `xml:"TransactionID,omitempty" json:"transactionID,omitempty"`
	CustomerID        string         `xml:"CustomerID,omitempty" json:"customerID,omitempty"`
	SupplierID        string         `xml:"SupplierID,omitempty" json:"supplierID,omitempty"`
	SourceID          string         `xml:"SourceID" json:"sourceID"`
	EACCode           string         `xml:"EACCode,omitempty" json:"eacCode,omitempty"`
	MovementComments  string         `xml:"MovementComments,omitempty" json:"movementComments,omitempty"`
	ShipTo            *ShippingPoint `xml:"ShipTo,omitempty" json:"shipTo,omitempty"`
	ShipFrom          *ShippingPoint `xml:"ShipFrom,omitempty" json:"shipFrom,omitempty"`
	MovementEndTime   string         `xml:"MovementEndTime,omitempty" json:"movementEndTime,omitempty"`
	MovementStartTime string         `xml:"MovementStartTime" json:"movementStartTime"`
	ATDocCodeID       string         `xml:"ATDocCodeID,omitempty" json:"atDocCodeID,omitempty"`
	Lines             []MovementLine `xml:"Line" json:"lines"`
	DocumentTotals    DocumentTotals `xml:"DocumentTotals" json:"documentTotals"`
}

type MovementLine struct {
	LineNumber          int                  `xml:"LineNumber" json:"lineNumber"`
	OrderReferences     []OrderReference     `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	ProductCode         string               `xml:"ProductCode" json:"productCode"`
	ProductDescription  string               `xml:"ProductDescription" json:"productDescription"`
	Quantity            string               `xml:"Quantity" json:"quantity"`
	UnitOfMeasure       string               `xml:"UnitOfMeasure" json:"unitOfMeasure"`
	UnitPrice           string               `xml:"UnitPrice" json:"unitPrice"`
	Description         string               `xml:"Description" json:"description"`
	ProductSerialNumber *ProductSerialNumber `xml:"ProductSerialNumber,omitempty" json:"productSerialNumber,omitempty"`
	DebitAmount         string               `xml:"DebitAmount,omitempty" json:"debitAmount,omitempty"`
	CreditAmount        string               `xml:"CreditAmount,omitempty" json:"creditAmount,omitempty"`
	Tax                 *MovementTax         `xml:"Tax,omitempty" json:"tax,omitempty"`
	TaxExemptionReason  string               `xml:"TaxExemptionReason,omitempty" json:"taxExemptionReason,omitempty"`
	TaxExemptionCode    string               `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
	SettlementAmount    string               `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	CustomsInformation  *CustomsInformation  `xml:"CustomsInformation,omitempty" json:"customsInformation,omitempty"`
}

type DocumentTotals struct {
	TaxPayable string    `xml:"TaxPayable" json:"taxPayable"`
	NetTotal   string    `xml:"NetTotal" json:"netTotal"`
	GrossTotal string    `xml:"GrossTotal" json:"grossTotal"`
	Currency   *Currency `xml:"Currency,omitempty" json:"currency,omitempty"`
}

// ---- 4.3 WorkingDocuments ----

type WorkingDocuments struct {
	NumberOfEntries int            `xml:"NumberOfEntries" json:"numberOfEntries"`
	TotalDebit      string         `xml:"TotalDebit" json:"totalDebit"`
	TotalCredit     string         `xml:"TotalCredit" json:"totalCredit"`
	WorkDocuments   []WorkDocument `xml:"WorkDocument,omitempty" json:"workDocuments,omitempty"`
}

type WorkStatus struct {
	WorkStatus     string `xml:"WorkStatus" json:"workStatus"`
	WorkStatusDate string `xml:"WorkStatusDate" json:"workStatusDate"`
	Reason         string `xml:"Reason,omitempty" json:"reason,omitempty"`
	SourceID       string `xml:"SourceID" json:"sourceID"`
	SourceBilling  string `xml:"SourceBilling" json:"sourceBilling"`
}

type WorkDocument struct {
	DocumentNumber  string         `xml:"DocumentNumber" json:"documentNumber"`
	ATCUD           string         `xml:"ATCUD" json:"atcud"`
	DocumentStatus  WorkStatus     `xml:"DocumentStatus" json:"documentStatus"`
	Hash            string         `xml:"Hash" json:"hash"`
	HashControl     string         `xml:"HashControl" json:"hashControl"`
	Period          int            `xml:"Period,omitempty" json:"period,omitempty"`
	WorkDate        string         `xml:"WorkDate" json:"workDate"`
	WorkType        string         `xml:"WorkType" json:"workType"`
	SourceID        string         `xml:"SourceID" json:"sourceID"`
	EACCode         string         `xml:"EACCode,omitempty" json:"eacCode,omitempty"`
	SystemEntryDate string         `xml:"SystemEntryDate" json:"systemEntryDate"`
	TransactionID   string         `xml:"TransactionID,omitempty" json:"transactionID,omitempty"`
	CustomerID      string         `xml:"CustomerID" json:"customerID"`
	Lines           []WorkLine     `xml:"Line" json:"lines"`
	DocumentTotals  DocumentTotals `xml:"DocumentTotals" json:"documentTotals"`
}

type WorkLine struct {
	LineNumber          int                  `xml:"LineNumber" json:"lineNumber"`
	OrderReferences     []OrderReference     `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	ProductCode         string               `xml:"ProductCode" json:"productCode"`
	ProductDescription  string               `xml:"ProductDescription" json:"productDescription"`
	Quantity            string               `xml:"Quantity" json:"quantity"`
	UnitOfMeasure       string               `xml:"UnitOfMeasure" json:"unitOfMeasure"`
	UnitPrice           string               `xml:"UnitPrice" json:"unitPrice"`
	TaxBase             string               `xml:"TaxBase,omitempty" json:"taxBase,omitempty"`
	TaxPointDate        string               `xml:"TaxPointDate" json:"taxPointDate"`
	References          []Reference          `xml:"References,omitempty" json:"references,omitempty"`
	Description         string               `xml:"Description" json:"description"`
	ProductSerialNumber *ProductSerialNumber `xml:"ProductSerialNumber,omitempty" json:"productSerialNumber,omitempty"`
	DebitAmount         string               `xml:"DebitAmount,omitempty" json:"debitAmount,omitempty"`
	CreditAmount        string               `xml:"CreditAmount,omitempty" json:"creditAmount,omitempty"`
	Tax                 *Tax                 `xml:"Tax,omitempty" json:"tax,omitempty"`
	TaxExemptionReason  string               `xml:"TaxExemptionReason,omitempty" json:"taxExemptionReason,omitempty"`
	TaxExemptionCode    string               `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
	SettlementAmount    string               `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	CustomsInformation  *CustomsInformation  `xml:"CustomsInformation,omitempty" json:"customsInformation,omitempty"`
}

// ---- 4.4 Payments ----

type Payments struct {
	NumberOfEntries int       `xml:"NumberOfEntries" json:"numberOfEntries"`
	TotalDebit      string    `xml:"TotalDebit" json:"totalDebit"`
	TotalCredit     string    `xml:"TotalCredit" json:"totalCredit"`
	Payments        []Payment `xml:"Payment,omitempty" json:"payments,omitempty"`
}

type PaymentStatus struct {
	PaymentStatus     string `xml:"PaymentStatus" json:"paymentStatus"`
	PaymentStatusDate string `xml:"PaymentStatusDate" json:"paymentStatusDate"`
	Reason            string `xml:"Reason,omitempty" json:"reason,omitempty"`
	SourceID          string `xml:"SourceID" json:"sourceID"`
	SourcePayment     string `xml:"SourcePayment" json:"sourcePayment"`
}

type Payment struct {
	PaymentRefNo    string           `xml:"PaymentRefNo" json:"paymentRefNo"`
	ATCUD           string           `xml:"ATCUD" json:"atcud"`
	Period          int              `xml:"Period,omitempty" json:"period,omitempty"`
	TransactionID   string           `xml:"TransactionID,omitempty" json:"transactionID,omitempty"`
	TransactionDate string           `xml:"TransactionDate" json:"transactionDate"`
	PaymentType     string           `xml:"PaymentType" json:"paymentType"`
	Description     string           `xml:"Description,omitempty" json:"description,omitempty"`
	SystemID        string           `xml:"SystemID,omitempty" json:"systemID,omitempty"`
	DocumentStatus  PaymentStatus    `xml:"DocumentStatus" json:"documentStatus"`
	PaymentMethods  []PaymentMethod  `xml:"PaymentMethod,omitempty" json:"paymentMethods,omitempty"`
	SourceID        string           `xml:"SourceID" json:"sourceID"`
	SystemEntryDate string           `xml:"SystemEntryDate" json:"systemEntryDate"`
	CustomerID      string           `xml:"CustomerID" json:"customerID"`
	Lines           []PaymentLine    `xml:"Line" json:"lines"`
	DocumentTotals  PaymentTotals    `xml:"DocumentTotals" json:"documentTotals"`
	WithholdingTax  []WithholdingTax `xml:"WithholdingTax,omitempty" json:"withholdingTax,omitempty"`
}

type SourceDocumentID struct {
	OriginatingON string `xml:"OriginatingON" json:"originatingON"`
	InvoiceDate   string `xml:"InvoiceDate" json:"invoiceDate"`
	Description   string `xml:"Description,omitempty" json:"description,omitempty"`
}

type PaymentLine struct {
	LineNumber         int                `xml:"LineNumber" json:"lineNumber"`
	SourceDocumentIDs  []SourceDocumentID `xml:"SourceDocumentID" json:"sourceDocumentIDs"`
	SettlementAmount   string             `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	DebitAmount        string             `xml:"DebitAmount,omitempty" json:"debitAmount,omitempty"`
	CreditAmount       string             `xml:"CreditAmount,omitempty" json:"creditAmount,omitempty"`
	Tax                *Tax               `xml:"Tax,omitempty" json:"tax,omitempty"`
	TaxExemptionReason string             `xml:"TaxExemptionReason,omitempty" json:"taxExemptionReason,omitempty"`
	TaxExemptionCode   string             `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
}

type PaymentSettlement struct {
	SettlementAmount string `xml:"SettlementAmount" json:"settlementAmount"`
}

type PaymentTotals struct {
	TaxPayable string             `xml:"TaxPayable" json:"taxPayable"`
	NetTotal   string             `xml:"NetTotal" json:"netTotal"`
	GrossTotal string             `xml:"GrossTotal" json:"grossTotal"`
	Settlement *PaymentSettlement `xml:"Settlement,omitempty" json:"settlement,omitempty"`
	Currency   *Currency          `xml:"Currency,omitempty" json:"currency,omitempty"`
}
