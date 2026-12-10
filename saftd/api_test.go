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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		HTTPClient: &http.Client{Transport: toSaftd{find: at(srv.URL+"/mcp", testToken)}},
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

func TestAdversarialHardening(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	_, xmlStr := sampleBillingSAFT(t, priv)

	_, h := newService(testToken, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Lowercase "bearer" authorization scheme must be accepted (RFC 6750 / RFC 9110).
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/lists", nil)
	req.Header.Set("Authorization", "bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase bearer got %d, want 200", resp.StatusCode)
	}

	// 2. Decode error must NEVER echo XML content or NIFs.
	badXML := strings.Replace(xmlStr, "<FiscalYear>2026</FiscalYear>", "<FiscalYear>NIF-501442600-SECRET</FiscalYear>", 1)
	resp, raw := doJSON(t, http.MethodPost, srv.URL+"/v1/saft/validate", testToken, map[string]string{"xml": badXML})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad XML = %d, want 400: %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "501442600") || strings.Contains(string(raw), "SECRET") {
		t.Fatalf("decode error leaked input value: %s", raw)
	}

	// 3. Keyref error must NEVER echo CustomerID value.
	badKeyref := strings.Replace(xmlStr, "<CustomerID>C1</CustomerID>", "<CustomerID>NIF-501442600-JOAO</CustomerID>", 2)
	badKeyref = strings.Replace(badKeyref, "<CustomerID>NIF-501442600-JOAO</CustomerID>", "<CustomerID>C1</CustomerID>", 1)
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/validate", testToken, map[string]string{"xml": badKeyref})
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "NIF-501442600-JOAO") {
		t.Fatalf("keyref leaked CustomerID: status=%d body=%s", resp.StatusCode, raw)
	}

	// 4. Sparse saft_parse must emit non-null arrays matching outputSchema.
	sparse := `<?xml version="1.0"?><AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:PT_1.04_01"><Header/><MasterFiles><GeneralLedgerAccounts/></MasterFiles><GeneralLedgerEntries><Journal><Transaction><Lines/></Transaction></Journal></GeneralLedgerEntries><SourceDocuments><SalesInvoices><Invoice/></SalesInvoices><Payments><Payment><Line/></Payment></Payments></SourceDocuments></AuditFile>`
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/parse", testToken, map[string]string{"xml": sparse})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("parse sparse = %d: %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), `:null`) {
		t.Fatalf("sparse parse emitted null array: %s", raw)
	}

	// 5. verify-hashes with initialHashes (monthly slice) and forged Hash='0' rejection.
	h1, err := saft.SignHash("2026-03-01", "2026-03-01T10:00:00", "FT A2026/1", "100.00", "", priv)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := saft.SignHash("2026-04-01", "2026-04-01T10:00:00", "FT A2026/2", "123.00", h1, priv)
	if err != nil {
		t.Fatal(err)
	}
	af2, _ := sampleBillingSAFT(t, priv)
	af2.SourceDocuments.SalesInvoices.Invoices[0].InvoiceNo = "FT A2026/2"
	af2.SourceDocuments.SalesInvoices.Invoices[0].InvoiceDate = "2026-04-01"
	af2.SourceDocuments.SalesInvoices.Invoices[0].SystemEntryDate = "2026-04-01T10:00:00"
	af2.SourceDocuments.SalesInvoices.Invoices[0].Hash = h2
	var buf bytes.Buffer
	if err := saft.Write(&buf, &af2); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml":           buf.String(),
		"publicKeyPEM":  pubPEM,
		"initialHashes": map[string]string{"FT A2026": h1},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":true`) {
		t.Fatalf("anchored verify-hashes = %d: %s", resp.StatusCode, raw)
	}

	// Forged Hash='0' in certified software must fail verify-hashes.
	forged := strings.Replace(xmlStr, "<Hash>"+af2.SourceDocuments.SalesInvoices.Invoices[0].Hash+"</Hash>", "<Hash>0</Hash>", 1)
	if !strings.Contains(forged, "<Hash>0</Hash>") {
		// Replace sampleBillingSAFT's original hash.
		i := strings.Index(xmlStr, "<Hash>")
		j := strings.Index(xmlStr, "</Hash>")
		forged = xmlStr[:i] + "<Hash>0" + xmlStr[j:]
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml":          forged,
		"publicKeyPEM": pubPEM,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("forged Hash='0' should return valid=false: %d %s", resp.StatusCode, raw)
	}
}

func TestRunCheckExitCodesAndCancel(t *testing.T) {
	// Missing file -> exit code 2 (operational error).
	err := runCheck(context.Background(), []string{"/nonexistent/file.xml"})
	var ee *exitError
	if err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("expected file error, got %v", err)
	}
	if !isExitCode(err, 2) {
		t.Fatalf("expected exit code 2 for missing file, got %T %v", err, err)
	}
	_ = ee

	// Pre-canceled context -> exit code 2 immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runCheck(ctx, []string{"-"}); !isExitCode(err, 2) {
		t.Fatalf("expected exit code 2 on canceled ctx, got %v", err)
	}

	// Hash-related CLI flags without --pub -> exit code 2.
	for _, args := range [][]string{
		{"--initial-hashes", "/nonexistent.json", "/nonexistent.xml"},
		{"--allow-uncertified", "/nonexistent.xml"},
		{"--additional-pub", "/nonexistent.pem", "/nonexistent.xml"},
	} {
		if err := runCheck(context.Background(), args); !isExitCode(err, 2) {
			t.Fatalf("runCheck(%v) should exit 2 without --pub, got %v", args, err)
		}
	}
}

func TestRound2DaemonHardening(t *testing.T) {
	priv1, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := func(pub *rsa.PublicKey) string {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	pub1PEM := pubPEM(&priv1.PublicKey)
	pub2PEM := pubPEM(&priv2.PublicKey)

	svc, h := newService(testToken, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(h)
	defer srv.Close()

	_, xmlStr := sampleBillingSAFT(t, priv1)

	// 1. Forged SourceBilling="M" + Hash="0" must fail HTTP verify-hashes.
	forgeM := strings.Replace(xmlStr, "<SourceBilling>P</SourceBilling>", "<SourceBilling>M</SourceBilling>", 1)
	i, j := strings.Index(forgeM, "<Hash>"), strings.Index(forgeM, "</Hash>")
	forgeM = forgeM[:i] + "<Hash>0" + forgeM[j:]
	resp, raw := doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": forgeM, "publicKeyPEM": pub1PEM,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("forgeM should fail verify-hashes: %d %s", resp.StatusCode, raw)
	}

	// 2. SoftwareCertificateNumber=0 + Hash="0" fails by default (strict).
	forgeCert0 := strings.Replace(xmlStr, "<SoftwareCertificateNumber>1234</SoftwareCertificateNumber>", "<SoftwareCertificateNumber>0</SoftwareCertificateNumber>", 1)
	i, j = strings.Index(forgeCert0, "<Hash>"), strings.Index(forgeCert0, "</Hash>")
	forgeCert0 = forgeCert0[:i] + "<Hash>0" + forgeCert0[j:]
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": forgeCert0, "publicKeyPEM": pub1PEM,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("cert=0 Hash=0 should fail strict verify-hashes: %d %s", resp.StatusCode, raw)
	}

	// 3. Saturated / renamed XML fails verify-hashes (never valid:true, checked:0) and warns in summarize.
	renamed := strings.Replace(strings.Replace(xmlStr, "<SourceDocuments>", "<SourceDocumentsX>", 1), "</SourceDocuments>", "</SourceDocumentsX>", 1)
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": renamed, "publicKeyPEM": pub1PEM,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("renamed SourceDocumentsX should fail verify-hashes: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/summarize", testToken, map[string]any{"xml": renamed})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "structural errors") {
		t.Fatalf("renamed SourceDocumentsX should report structural error in summarize: %d %s", resp.StatusCode, raw)
	}

	// 4. Integrated SourceBilling="I" signed by priv2 verifies with additionalPublicKeysPEM (HTTP) and --additional-pub (CLI).
	afI, _ := sampleBillingSAFT(t, priv2)
	afI.SourceDocuments.SalesInvoices.Invoices[0].DocumentStatus.SourceBilling = "I"
	afI.SourceDocuments.SalesInvoices.Invoices[0].HashControl = "9999.1"
	var bufI bytes.Buffer
	if err := saft.Write(&bufI, &afI); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": bufI.String(), "publicKeyPEM": pub1PEM, "additionalPublicKeysPEM": []string{pub2PEM},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":true`) {
		t.Fatalf("SourceBilling=I with additionalPublicKeysPEM failed: %d %s", resp.StatusCode, raw)
	}

	tmpDir := t.TempDir()
	xmlPath := filepath.Join(tmpDir, "integrated.xml")
	pub1Path := filepath.Join(tmpDir, "pub1.pem")
	pub2Path := filepath.Join(tmpDir, "pub2.pem")
	_ = os.WriteFile(xmlPath, bufI.Bytes(), 0o600)
	_ = os.WriteFile(pub1Path, []byte(pub1PEM), 0o600)
	_ = os.WriteFile(pub2Path, []byte(pub2PEM), 0o600)
	if err := runCheck(context.Background(), []string{"--pub", pub1Path, "--additional-pub", pub2Path, xmlPath}); err != nil {
		t.Fatalf("CLI --additional-pub failed on valid SourceBilling=I doc: %v", err)
	}

	// 5. Oversized InvoiceNo in verify-hashes produces bounded response (never echoes 256 KiB).
	bigNo := "FT A/" + strings.Repeat("9", 256*1024)
	bigXML := strings.Replace(xmlStr, "<InvoiceNo>FT A2026/1</InvoiceNo>", "<InvoiceNo>"+bigNo+"</InvoiceNo>", 1)
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": bigXML, "publicKeyPEM": pub1PEM,
	})
	if resp.StatusCode != http.StatusOK || len(raw) > 4096 {
		t.Fatalf("oversized InvoiceNo response too big or bad status: status=%d len=%d", resp.StatusCode, len(raw))
	}

	// 6. Concurrency semaphore bounds in-flight SAF-T work BEFORE reading HTTP request bodies.
	for k := 0; k < maxConcurrentOps; k++ {
		svc.sem <- struct{}{}
	}
	defer func() {
		for k := 0; k < maxConcurrentOps; k++ {
			<-svc.sem
		}
	}()
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := svc.acquireSlot(shortCtx); err == nil {
		t.Fatal("acquireSlot unexpectedly succeeded while all concurrency slots were occupied")
	}
	// Verify HTTP middleware returns 503 BEFORE reading body when saturated.
	satReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/saft/validate", strings.NewReader(`{"xml":"<AuditFile/>"}`))
	satReq.Header.Set("Content-Type", "application/json")
	satReq.Header.Set("Authorization", "Bearer "+testToken)
	satResp, err := http.DefaultClient.Do(satReq)
	if err != nil {
		t.Fatalf("saturated POST failed: %v", err)
	}
	satResp.Body.Close()
	if satResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("saturated POST status = %d, want 503", satResp.StatusCode)
	}

	// Release slots before testing additionalPublicKeysPEM cap & unsupported charset message.
	for k := 0; k < maxConcurrentOps; k++ {
		<-svc.sem
	}
	defer func() {
		for k := 0; k < maxConcurrentOps; k++ {
			svc.sem <- struct{}{}
		}
	}()

	// 7. >32 additionalPublicKeysPEM rejected with 422 before any RSA verification.
	manyKeys := make([]string, saft.MaxAdditionalKeys+1)
	for k := range manyKeys {
		manyKeys[k] = pub2PEM
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/verify-hashes", testToken, map[string]any{
		"xml": xmlStr, "publicKeyPEM": pub1PEM, "additionalPublicKeysPEM": manyKeys,
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("too many additionalPublicKeysPEM = %d, want 422: %s", resp.StatusCode, raw)
	}

	// 8. Unsupported charset over HTTP reports clear encoding message.
	badCharset := strings.Replace(xmlStr, `encoding="UTF-8"`, `encoding="Shift_JIS"`, 1)
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/saft/validate", testToken, map[string]any{"xml": badCharset})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "unsupported XML character encoding") {
		t.Fatalf("unsupported charset HTTP = %d: %s", resp.StatusCode, raw)
	}

	// 9. R4-1: Non-blocking MCP execution semaphore immediately rejects excess tool calls with 503
	//    without deadlocking HTTP s.sem even if disconnected MCP sessions still occupy slots.
	for k := 0; k < maxConcurrentOps; k++ {
		svc.mcpSem <- struct{}{}
	}
	mcpCtx := context.Background()
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "r4-sem-test", Version: "0"}, nil)
	cs, err := mcpClient.Connect(mcpCtx, &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + "/mcp",
		HTTPClient: &http.Client{Transport: toSaftd{find: at(srv.URL+"/mcp", testToken)}},
	}, nil)
	if err != nil {
		for k := 0; k < maxConcurrentOps; k++ {
			<-svc.mcpSem
		}
		t.Fatalf("MCP connect while mcpSem full failed: %v", err)
	}
	toolRes, err := cs.CallTool(mcpCtx, &mcp.CallToolParams{
		Name:      "saft_validate",
		Arguments: map[string]any{"xml": xmlStr},
	})
	for k := 0; k < maxConcurrentOps; k++ {
		<-svc.mcpSem
	}
	cs.Close()
	if err != nil || !toolRes.IsError || !strings.Contains(toolRes.Content[0].(*mcp.TextContent).Text, "503") {
		t.Fatalf("expected immediate 503 MCP tool error when mcpSem is full, got err=%v res=%+v", err, toolRes)
	}
}

func isExitCode(err error, want int) bool {
	if err == nil {
		return want == 0
	}
	var ee *exitError
	if ok := func() bool {
		for e := err; e != nil; {
			if x, ok := e.(*exitError); ok {
				ee = x
				return true
			}
			u, ok := e.(interface{ Unwrap() error })
			if !ok {
				return false
			}
			e = u.Unwrap()
		}
		return false
	}(); ok {
		return ee.code == want
	}
	return false
}
