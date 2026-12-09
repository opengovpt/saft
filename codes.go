package saft

import (
	"slices"
	"strings"
)

// Official SAF-T (PT) 1.04_01 code tables from AT's saftpt1.04_01.xsd (Portaria n.º 302/2016).
// Exported slices are provided for inspection and iteration; internal validation uses immutable
// lookup sets built at package init so mutating an exported slice cannot alter Check.

var TaxAccountingBases = []Code{
	{"C", "Contabilidade"},
	{"E", "Faturação emitida por terceiros"},
	{"F", "Faturação"},
	{"I", "Contabilidade integrada com a faturação"},
	{"P", "Faturação parcial"},
	{"R", "Recibos"},
	{"S", "Autofaturação"},
	{"T", "Documentos de transporte"},
}

var TaxonomyReferences = []Code{
	{"S", "SNC base (Taxonomia S)"},
	{"M", "SNC microentidades (Taxonomia M)"},
	{"N", "Normas Internacionais de Contabilidade (Taxonomia S)"},
	{"O", "Outros referenciais contabilísticos"},
}

var GroupingCategories = []Code{
	{"GR", "Conta de 1.º grau da contabilidade geral"},
	{"GA", "Conta agregadora ou integradora da contabilidade geral"},
	{"GM", "Conta de movimento da contabilidade geral"},
	{"AR", "Conta de 1.º grau da contabilidade analítica"},
	{"AA", "Conta agregadora ou integradora da contabilidade analítica"},
	{"AM", "Conta de movimento da contabilidade analítica"},
}

var ProductTypes = []Code{
	{"P", "Produtos"},
	{"S", "Serviços"},
	{"O", "Outros"},
	{"E", "Impostos Especiais de Consumo"},
	{"I", "Impostos, taxas e encargos parafiscais"},
}

var TransactionTypes = []Code{
	{"N", "Normal"},
	{"R", "Regularizações do período de tributação"},
	{"A", "Apuramento de resultados"},
	{"J", "Movimentos de ajustamento"},
}

var SourceBillings = []Code{
	{"P", "Documento produzido na aplicação"},
	{"I", "Documento integrado e produzido noutra aplicação"},
	{"M", "Documento proveniente de recuperação ou de emissão manual"},
}

var InvoiceTypes = []Code{
	{"FT", "Fatura"},
	{"FS", "Fatura simplificada"},
	{"FR", "Fatura-recibo"},
	{"ND", "Nota de débito"},
	{"NC", "Nota de crédito"},
	{"VD", "Venda a dinheiro (até 2012-12-31)"},
	{"TV", "Talão de venda (até 2012-12-31)"},
	{"TD", "Talão de devolução (até 2012-12-31)"},
	{"AA", "Alienação de ativos (até 2012-12-31)"},
	{"DA", "Devolução de ativos (até 2012-12-31)"},
	{"RP", "Prémio ou recibo de prémio (seguros)"},
	{"RE", "Estorno ou recibo de estorno (seguros)"},
	{"CS", "Imputação a co-seguradoras (seguros)"},
	{"LD", "Imputação a co-seguradora líder (seguros)"},
	{"RA", "Resseguro aceite (seguros)"},
}

var InvoiceStatuses = []Code{
	{"N", "Normal"},
	{"S", "Autofaturação"},
	{"A", "Anulado"},
	{"R", "Documento de resumo"},
	{"F", "Faturado"},
}

var MovementTypes = []Code{
	{"GR", "Guia de remessa"},
	{"GT", "Guia de transporte"},
	{"GA", "Guia de movimentação de ativos fixos próprios"},
	{"GC", "Guia de consignação"},
	{"GD", "Guia ou nota de devolução"},
}

var MovementStatuses = []Code{
	{"N", "Normal"},
	{"T", "Por conta de terceiros"},
	{"A", "Anulado"},
	{"F", "Faturado"},
	{"R", "Documento de resumo"},
}

var WorkTypes = []Code{
	{"CM", "Consultas de mesa"},
	{"CC", "Crédito de consignação"},
	{"FC", "Fatura de consignação (art. 38.º CIVA)"},
	{"FO", "Folhas de obra"},
	{"NE", "Nota de encomenda"},
	{"OU", "Outros"},
	{"OR", "Orçamentos"},
	{"PF", "Pró-forma"},
	{"DC", "Documentos de conferência (até 2017-06-30)"},
	{"RP", "Prémio ou recibo de prémio (seguros)"},
	{"RE", "Estorno ou recibo de estorno (seguros)"},
	{"CS", "Imputação a co-seguradoras (seguros)"},
	{"LD", "Imputação a co-seguradora líder (seguros)"},
	{"RA", "Resseguro aceite (seguros)"},
}

var WorkStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
	{"F", "Faturado"},
}

var PaymentTypes = []Code{
	{"RC", "Recibo emitido no âmbito do regime de IVA de Caixa"},
	{"RG", "Outros recibos emitidos"},
}

var PaymentStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
}

var PaymentMechanisms = []Code{
	{"CC", "Cartão crédito"},
	{"CD", "Cartão débito"},
	{"CH", "Cheque bancário"},
	{"CI", "Crédito documentário internacional"},
	{"CO", "Cheque ou cartão oferta"},
	{"CS", "Compensação de saldos em conta corrente"},
	{"DE", "Dinheiro eletrónico"},
	{"LC", "Letra comercial"},
	{"MB", "Referências de pagamento para Multibanco"},
	{"NU", "Numerário"},
	{"OU", "Outros meios"},
	{"PR", "Permuta de bens"},
	{"TB", "Transferência bancária ou débito direto autorizado"},
	{"TR", "Títulos de compensação extrassalarial"},
}

var TaxTypes = []Code{
	{"IVA", "Imposto sobre o Valor Acrescentado"},
	{"IS", "Imposto do Selo"},
	{"NS", "Não sujeito a IVA ou IS"},
}

var MovementTaxTypes = []Code{
	{"IVA", "Imposto sobre o Valor Acrescentado"},
	{"NS", "Não sujeito"},
}

var MovementTaxCodes = []Code{
	{"RED", "Taxa reduzida"},
	{"INT", "Taxa intermédia"},
	{"NOR", "Taxa normal"},
	{"ISE", "Isenta"},
	{"OUT", "Outros"},
	{"NS", "Não sujeito"},
}

var TaxCodes = []Code{
	{"RED", "Taxa reduzida"},
	{"INT", "Taxa intermédia"},
	{"NOR", "Taxa normal"},
	{"ISE", "Isenta"},
	{"OUT", "Outros"},
	{"NS", "Não sujeito"},
	{"NA", "Não aplicável"},
}

var TaxRegions = []Code{
	{"PT", "Portugal Continental"},
	{"PT-AC", "Região Autónoma dos Açores"},
	{"PT-MA", "Região Autónoma da Madeira"},
}

var WithholdingTaxTypes = []Code{
	{"IRS", "Imposto sobre o Rendimento das Pessoas Singulares"},
	{"IRC", "Imposto sobre o Rendimento das Pessoas Coletivas"},
	{"IS", "Imposto do Selo"},
}

var TaxExemptionCodes = []Code{
	{"M01", "Artigo 16.º, n.º 6 do CIVA"},
	{"M02", "Artigo 6.º do Decreto-Lei n.º 198/90, de 19 de junho"},
	{"M04", "Isento artigo 13.º do CIVA"},
	{"M05", "Isento artigo 14.º do CIVA"},
	{"M06", "Isento artigo 15.º do CIVA"},
	{"M07", "Isento artigo 9.º do CIVA"},
	{"M09", "IVA - não confere direito a dedução"},
	{"M10", "IVA - regime de isenção (artigo 53.º do CIVA)"},
	{"M11", "Regime particular do tabaco"},
	{"M12", "Regime da margem de lucro - Agências de viagens"},
	{"M13", "Regime da margem de lucro - Bens em segunda mão"},
	{"M14", "Regime da margem de lucro - Objetos de arte"},
	{"M15", "Regime da margem de lucro - Objetos de coleção e antiguidades"},
	{"M16", "Isento artigo 14.º do RITI"},
	{"M19", "Outras isenções temporárias determinadas em diploma próprio"},
	{"M20", "IVA - regime forfetário"},
	{"M21", "IVA - não confere direito à dedução (ou expressão similar)"},
	{"M25", "Mercadorias à consignação"},
	{"M26", "Isenção de IVA com direito à dedução no cabaz alimentar"},
	{"M30", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea i) do CIVA)"},
	{"M31", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea j) do CIVA)"},
	{"M32", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea l) do CIVA)"},
	{"M33", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea m) do CIVA)"},
	{"M34", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea n) do CIVA)"},
	{"M40", "IVA - autoliquidação (artigo 6.º, n.º 6, alínea a) do CIVA, a contrário)"},
	{"M41", "IVA - autoliquidação (artigo 8.º, n.º 3 do RITI)"},
	{"M42", "IVA - autoliquidação (Decreto-Lei n.º 21/2007, de 29 de janeiro)"},
	{"M43", "IVA - autoliquidação (Decreto-Lei n.º 362/99, de 16 de setembro)"},
	{"M99", "Não sujeito ou não tributado"},
}

// Immutable copies & lookup sets initialized at startup so mutating exported slices cannot affect Check or List.
var (
	allListsImmutable = map[string][]Code{}

	setTaxAccountingBases  map[string]bool
	setTaxonomyReferences  map[string]bool
	setGroupingCategories  map[string]bool
	setProductTypes        map[string]bool
	setTransactionTypes    map[string]bool
	setSourceBillings      map[string]bool
	setInvoiceTypes        map[string]bool
	setInvoiceStatuses     map[string]bool
	setMovementTypes       map[string]bool
	setMovementStatuses    map[string]bool
	setWorkTypes           map[string]bool
	setWorkStatuses        map[string]bool
	setPaymentTypes        map[string]bool
	setPaymentStatuses     map[string]bool
	setPaymentMechanisms   map[string]bool
	setTaxTypes            map[string]bool
	setMovementTaxTypes    map[string]bool
	setMovementTaxCodes    map[string]bool
	setWithholdingTaxTypes map[string]bool

	// Exact ISO 3166-1 alpha-2 country list from saftpt1.04_01.xsd line 1123.
	validCountries = toSet(strings.Split(
		"AD|AE|AF|AG|AI|AL|AM|AO|AQ|AR|AS|AT|AU|AW|AX|AZ|BA|BB|BD|BE|BF|BG|BH|BI|BJ|BL|BM|BN|BO|BQ|BR|BS|BT|BV|BW|BY|BZ|CA|CC|CD|CF|CG|CH|CI|CK|CL|CM|CN|CO|CR|CU|CV|CW|CX|CY|CZ|DE|DJ|DK|DM|DO|DZ|EC|EE|EG|EH|ER|ES|ET|FI|FJ|FK|FM|FO|FR|GA|GB|GD|GE|GF|GG|GH|GI|GL|GM|GN|GP|GQ|GR|GS|GT|GU|GW|GY|HK|HM|HN|HR|HT|HU|ID|IE|IL|IM|IN|IO|IQ|IR|IS|IT|JE|JM|JO|JP|KE|KG|KH|KI|KM|KN|KP|KR|KW|KY|KZ|LA|LB|LC|LI|LK|LR|LS|LT|LU|LV|LY|MA|MC|MD|ME|MF|MG|MH|MK|ML|MM|MN|MO|MP|MQ|MR|MS|MT|MU|MV|MW|MX|MY|MZ|NA|NC|NE|NF|NG|NI|NL|NO|NP|NR|NU|NZ|OM|PA|PE|PF|PG|PH|PK|PL|PM|PN|PR|PS|PT|PW|PY|QA|RE|RO|RS|RU|RW|SA|SB|SC|SD|SE|SG|SH|SI|SJ|SK|SL|SM|SN|SO|SR|SS|ST|SV|SX|SY|SZ|TC|TD|TF|TG|TH|TJ|TK|TL|TM|TN|TO|TR|TT|TV|TW|TZ|UA|UG|UM|US|UY|UZ|VA|VC|VE|VG|VI|VN|VU|WF|WS|XK|YE|YT|ZA|ZM|ZW",
		"|"))

	// Exact non-EUR ISO 4217 currency list from saftpt1.04_01.xsd line 1133.
	validCurrencies = toSet(strings.Split(
		"AED|AFN|ALL|AMD|ANG|AOA|ARS|AUD|AWG|AZN|BAM|BBD|BDT|BGN|BHD|BIF|BMD|BND|BOB|BOV|BRL|BSD|BTN|BWP|BYN|BYR|BZD|CAD|CDF|CHE|CHF|CHW|CLF|CLP|CNY|COP|COU|CRC|CUC|CUP|CVE|CZK|DJF|DKK|DOP|DZD|EGP|ERN|ETB|FJD|FKP|GBP|GEL|GHS|GIP|GMD|GNF|GTQ|GYD|HKD|HNL|HRK|HTG|HUF|IDR|ILS|INR|IQD|IRR|ISK|JMD|JOD|JPY|KES|KGS|KHR|KMF|KPW|KRW|KWD|KYD|KZT|LAK|LBP|LKR|LRD|LSL|LTL|LVL|LYD|MAD|MDL|MGA|MKD|MMK|MNT|MOP|MRO|MRU|MUR|MVR|MWK|MXN|MXV|MYR|MZN|NAD|NGN|NIO|NOK|NPR|NZD|OMR|PAB|PEN|PGK|PHP|PKR|PLN|PYG|QAR|RON|RSD|RUB|RWF|SAR|SBD|SCR|SDG|SEK|SGD|SHP|SLE|SLL|SOS|SRD|SSP|STD|STN|SVC|SYP|SZL|THB|TJS|TMT|TND|TOP|TRY|TTD|TWD|TZS|UAH|UGX|USD|USN|USS|UYI|UYU|UZS|VED|VEF|VES|VND|VUV|WST|XAF|XAG|XAU|XBA|XBB|XBC|XBD|XCD|XDR|XFU|XOF|XPD|XPF|XPT|XSU|XUA|YER|ZAR|ZMW|ZWL|EEK|SKK|TMM|ZMK|ZWD|ZWR",
		"|"))
)

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func codesToSet(list []Code) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, c := range list {
		m[c.Code] = true
	}
	return m
}

func cloneCodes(list []Code) []Code {
	out := make([]Code, len(list))
	copy(out, list)
	return out
}

func init() {
	raw := map[string][]Code{
		"tax_accounting_bases":  TaxAccountingBases,
		"taxonomy_references":   TaxonomyReferences,
		"grouping_categories":   GroupingCategories,
		"product_types":         ProductTypes,
		"transaction_types":     TransactionTypes,
		"source_billings":       SourceBillings,
		"invoice_types":         InvoiceTypes,
		"invoice_statuses":      InvoiceStatuses,
		"movement_types":        MovementTypes,
		"movement_statuses":     MovementStatuses,
		"work_types":            WorkTypes,
		"work_statuses":         WorkStatuses,
		"payment_types":         PaymentTypes,
		"payment_statuses":      PaymentStatuses,
		"payment_mechanisms":    PaymentMechanisms,
		"tax_types":             TaxTypes,
		"movement_tax_types":    MovementTaxTypes,
		"movement_tax_codes":    MovementTaxCodes,
		"tax_codes":             TaxCodes,
		"tax_regions":           TaxRegions,
		"withholding_tax_types": WithholdingTaxTypes,
		"tax_exemption_codes":   TaxExemptionCodes,
	}
	for k, v := range raw {
		allListsImmutable[k] = cloneCodes(v)
	}
	setTaxAccountingBases = codesToSet(TaxAccountingBases)
	setTaxonomyReferences = codesToSet(TaxonomyReferences)
	setGroupingCategories = codesToSet(GroupingCategories)
	setProductTypes = codesToSet(ProductTypes)
	setTransactionTypes = codesToSet(TransactionTypes)
	setSourceBillings = codesToSet(SourceBillings)
	setInvoiceTypes = codesToSet(InvoiceTypes)
	setInvoiceStatuses = codesToSet(InvoiceStatuses)
	setMovementTypes = codesToSet(MovementTypes)
	setMovementStatuses = codesToSet(MovementStatuses)
	setWorkTypes = codesToSet(WorkTypes)
	setWorkStatuses = codesToSet(WorkStatuses)
	setPaymentTypes = codesToSet(PaymentTypes)
	setPaymentStatuses = codesToSet(PaymentStatuses)
	setPaymentMechanisms = codesToSet(PaymentMechanisms)
	setTaxTypes = codesToSet(TaxTypes)
	setMovementTaxTypes = codesToSet(MovementTaxTypes)
	setMovementTaxCodes = codesToSet(MovementTaxCodes)
	setWithholdingTaxTypes = codesToSet(WithholdingTaxTypes)
}

// List returns an independent copy of the named SAF-T (PT) code table, or false if unknown.
func List(name string) ([]Code, bool) {
	src, ok := allListsImmutable[name]
	if !ok {
		return nil, false
	}
	return cloneCodes(src), true
}

// ListNames returns the sorted names accepted by List.
func ListNames() []string {
	names := make([]string, 0, len(allListsImmutable))
	for k := range allListsImmutable {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
