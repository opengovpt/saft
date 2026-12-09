package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/saft"
)

const testToken = "saftd-test-token-0123456789abcdef"

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func sampleBillingSAFT(t *testing.T, priv *rsa.PrivateKey) (saft.AuditFile, string) {
	t.Helper()
	h, err := saft.SignHash("2026-03-10", "2026-03-10T10:00:00", "FT A2026/1", "123.00", "", priv)
	if err != nil {
		t.Fatal(err)
	}
	af := saft.AuditFile{
		Header: saft.Header{
			AuditFileVersion:          saft.Version,
			CompanyID:                 "599999993",
			TaxRegistrationNumber:     "599999993",
			TaxAccountingBasis:        "F",
			CompanyName:               "Empresa Exemplo, Lda.",
			CompanyAddress:            saft.Address{AddressDetail: "Rua A 1", City: "Lisboa", PostalCode: "1000-001", Country: "PT"},
			FiscalYear:                2026,
			StartDate:                 "2026-03-01",
			EndDate:                   "2026-03-31",
			CurrencyCode:              saft.CurrencyEUR,
			DateCreated:               "2026-04-01",
			TaxEntity:                 "Global",
			ProductCompanyTaxID:       "599999993",
			SoftwareCertificateNumber: 1234,
			ProductID:                 "OpenGovSAFT/OpenGovPT",
			ProductVersion:            "0.1.0",
		},
		MasterFiles: saft.MasterFiles{
			Customers: []saft.Customer{{
				CustomerID: "C1", AccountID: saft.Unknown, CustomerTaxID: saft.ConsumidorFinal,
				CompanyName:    "Consumidor Final",
				BillingAddress: saft.Address{AddressDetail: "Desconhecido", City: "Lisboa", PostalCode: "1000-001", Country: "PT"},
			}},
			Products: []saft.Product{{
				ProductType: "S", ProductCode: "S1", ProductDescription: "Serviço de consultoria", ProductNumberCode: "S1",
			}},
			TaxTable: &saft.TaxTable{Entries: []saft.TaxTableEntry{{
				TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", Description: "Normal", TaxPercentage: "23.00",
			}}},
		},
		SourceDocuments: &saft.SourceDocuments{
			SalesInvoices: &saft.SalesInvoices{
				NumberOfEntries: 1,
				TotalDebit:      "0.00",
				TotalCredit:     "100.00",
				Invoices: []saft.Invoice{{
					InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1",
					DocumentStatus: saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-10T10:00:00", SourceID: "u1", SourceBilling: "P"},
					Hash:           h, HashControl: "1", InvoiceDate: "2026-03-10", InvoiceType: "FT",
					SourceID: "u1", SystemEntryDate: "2026-03-10T10:00:00", CustomerID: "C1",
					Lines: []saft.InvoiceLine{{
						LineNumber: 1, ProductCode: "S1", ProductDescription: "Serviço de consultoria",
						Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "100.00", TaxPointDate: "2026-03-10",
						Description: "Serviço", CreditAmount: "100.00",
						Tax: saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
					}},
					DocumentTotals: saft.InvoiceTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
		},
	}
	var buf bytes.Buffer
	if err := saft.Write(&buf, &af); err != nil {
		t.Fatal(err)
	}
	return af, buf.String()
}

func TestHTTPAndMCPEndToEnd(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	_, h := newService(testToken, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Auth enforced.
	resp, _ := doJSON(t, http.MethodGet, srv.URL+"/v1/lists", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /v1/lists = %d, want 401", resp.StatusCode)
	}

	af, xmlStr := sampleBillingSAFT(t, priv)

	// Build from JSON.
	resp, raw := doJSON(t, http.MethodPost, srv.URL+"/v1/saft/build", testToken, af)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "urn:OECD:StandardAuditFile-Tax:PT_1.04_01") {
		t.Fatalf("build = %d: %s", resp.StatusCode, raw)
	}

	// Validate XML.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/validate", testToken, map[string]string{"xml": xmlStr})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":true`) {
		t.Fatalf("validate = %d: %s", resp.StatusCode, raw)
	}

	// Summarize XML.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/summarize", testToken, map[string]string{"xml": xmlStr})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"totalGross":"123.00"`) {
		t.Fatalf("summarize = %d: %s", resp.StatusCode, raw)
	}

	// Verify Portaria 363/2010 RSA-SHA1 hash chain.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]string{
		"xml": xmlStr, "publicKeyPEM": pubPEM,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":true`) {
		t.Fatalf("verify-hashes = %d: %s", resp.StatusCode, raw)
	}

	// MCP end-to-end tool listing + call.
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + "/mcp",
		HTTPClient: &http.Client{Transport: bearerTransport{token: testToken}},
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect: %v", err)
	}
	defer cs.Close()

	tools := map[string]bool{}
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		tools[tool.Name] = true
	}
	for _, want := range []string{"saft_list_codes", "saft_get_list", "saft_validate", "saft_summarize", "saft_parse", "saft_build", "saft_hash_chars", "saft_verify_hashes"} {
		if !tools[want] {
			t.Errorf("missing MCP tool %q", want)
		}
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "saft_summarize",
		Arguments: map[string]any{"xml": xmlStr},
	})
	if err != nil || res.IsError {
		t.Fatalf("MCP saft_summarize failed: err=%v res=%+v", err, res)
	}
}

func TestOpenAPIGeneration(t *testing.T) {
	s, _ := newService(testToken, slog.New(slog.DiscardHandler))
	if b, err := json.Marshal(s.api.OpenAPI()); err != nil || !strings.Contains(string(b), `"3.1.0"`) {
		t.Fatalf("OpenAPI 3.1 failed: %v", err)
	}
	if b, err := s.api.OpenAPI().Downgrade(); err != nil || !strings.Contains(string(b), `"3.0.3"`) {
		t.Fatalf("OpenAPI 3.0.3 failed: %v", err)
	}
}
