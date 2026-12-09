package saft

import "slices"

// Official SAF-T (PT) 1.04_01 code tables from AT's saftpt1.04_01.xsd (Portaria n.º 302/2016).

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

var allLists = map[string][]Code{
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

// List returns a copy of the named SAF-T (PT) code table, or false if unknown.
func List(name string) ([]Code, bool) {
	src, ok := allLists[name]
	if !ok {
		return nil, false
	}
	out := make([]Code, len(src))
	copy(out, src)
	return out, true
}

// ListNames returns the sorted names accepted by List.
func ListNames() []string {
	names := make([]string, 0, len(allLists))
	for k := range allLists {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
