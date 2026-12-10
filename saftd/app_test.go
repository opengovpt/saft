package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/saft"
)

func testSaftdApp(t *testing.T) (*app, string, *bytes.Buffer, context.Context) {
	t.Helper()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s, h := newService(testToken, logger)
	s.appMode = true
	ctx, quit := context.WithCancel(context.Background())
	t.Cleanup(quit)
	a := &app{s: s, log: logger, quit: quit}
	a.routes()
	srv := httptest.NewServer(a.local(h))
	t.Cleanup(srv.Close)
	return a, srv.URL, &logBuf, ctx
}

func TestAppPageHeadersAndStaticAssets(t *testing.T) {
	_, base, _, _ := testSaftdApp(t)
	for _, tc := range []struct {
		path string
		ct   string
		sub  string
	}{
		{"/", "text/html; charset=utf-8", "SAF-T (PT) 1.04_01"},
		{"/app.css", "text/css; charset=utf-8", ":focus-visible"},
		{"/app.js", "text/javascript; charset=utf-8", "'use strict'"},
	} {
		resp, err := http.Get(base + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.ct {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.ct)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != pagePolicy {
			t.Errorf("GET %s CSP = %q, want %q", tc.path, got, pagePolicy)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s nosniff = %q", tc.path, got)
		}
		if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("GET %s Referrer-Policy = %q", tc.path, got)
		}
		if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("GET %s CORP = %q", tc.path, got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q", tc.path, got)
		}
		if !strings.Contains(string(b), tc.sub) {
			t.Errorf("GET %s missing %q", tc.path, tc.sub)
		}
	}
	jsBytes, err := pageFiles.ReadFile("page/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsBytes, []byte("innerHTML")) || bytes.Contains(jsBytes, []byte("outerHTML")) {
		t.Error("app.js must use textContent only, never innerHTML/outerHTML")
	}
}

func TestAppLocalCSRFAndHostGuards(t *testing.T) {
	_, base, _, _ := testSaftdApp(t)

	// DNS rebinding Host refused.
	req, _ := http.NewRequest(http.MethodGet, base+"/app/state", nil)
	req.Host = "evil.example:8080"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-loopback Host status = %d, want 403", resp.StatusCode)
	}

	// Foreign Origin refused.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/quit", strings.NewReader("{}"))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Saftd-App", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin status = %d, want 403", resp.StatusCode)
	}

	// Cross-site Sec-Fetch-Site refused.
	req, _ = http.NewRequest(http.MethodGet, base+"/app/state", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site Sec-Fetch-Site status = %d, want 403", resp.StatusCode)
	}

	// Non-JSON Content-Type refused with 415.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/saft/inspect", strings.NewReader(`{"xml":"<x/>"}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Saftd-App", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain POST status = %d, want 415", resp.StatusCode)
	}

	// Missing X-Saftd-App header refused with 403.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/saft/inspect", strings.NewReader(`{"xml":"<x/>"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("missing X-Saftd-App status = %d, want 403", resp.StatusCode)
	}
}

func TestAppInspectWindows1252HashesAndQuit(t *testing.T) {
	a, base, logBuf, ctx := testSaftdApp(t)

	postApp := func(path string, payload any) (*http.Response, []byte) {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Saftd-App", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	// 1. Build a signed SAF-T XML and verify both validation and RSA-SHA1 hash chain through /app/saft/inspect.
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	h1, err := saft.SignHash("2026-03-10", "2026-03-10T10:00:00", "FT A2026/1", "123.00", "", priv)
	if err != nil {
		t.Fatal(err)
	}
	af := &saft.AuditFile{
		Header: saft.Header{
			AuditFileVersion:          saft.Version,
			CompanyID:                 "599999993",
			TaxRegistrationNumber:     "599999993",
			TaxAccountingBasis:        "F",
			CompanyName:               "Serviços & Faturação, Lda.",
			CompanyAddress:            saft.Address{AddressDetail: "Rua A 1", City: "Lisboa", PostalCode: "1000-001", Country: "PT"},
			FiscalYear:                2026,
			StartDate:                 "2026-03-01",
			EndDate:                   "2026-03-31",
			CurrencyCode:              saft.CurrencyEUR,
			DateCreated:               "2026-04-02",
			TaxEntity:                 "Global",
			ProductCompanyTaxID:       "599999993",
			SoftwareCertificateNumber: 1234,
			ProductID:                 "OpenGovSAFT/OpenGovPT",
			ProductVersion:            "0.1.0",
		},
		MasterFiles: saft.MasterFiles{
			Customers: []saft.Customer{{
				CustomerID: "C001", AccountID: "Desconhecido", CustomerTaxID: saft.ConsumidorFinal,
				CompanyName: "Consumidor Final",
				BillingAddress: saft.Address{
					AddressDetail: "Desconhecido", City: "Lisboa", PostalCode: "1000-001", Country: "PT",
				},
			}},
			Products: []saft.Product{{
				ProductType: "S", ProductCode: "P1", ProductDescription: "Serviço", ProductNumberCode: "P1",
			}},
			TaxTable: &saft.TaxTable{
				Entries: []saft.TaxTableEntry{{
					TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", Description: "Normal", TaxPercentage: "23.00",
				}},
			},
		},
		SourceDocuments: &saft.SourceDocuments{
			SalesInvoices: &saft.SalesInvoices{
				NumberOfEntries: 1,
				TotalDebit:      "0.00",
				TotalCredit:     "100.00",
				Invoices: []saft.Invoice{{
					InvoiceNo:       "FT A2026/1",
					ATCUD:           "JJJ12345-1",
					DocumentStatus:  saft.InvoiceStatus{InvoiceStatus: "N", InvoiceStatusDate: "2026-03-10T10:00:00", SourceID: "admin", SourceBilling: "P"},
					Hash:            h1,
					HashControl:     "1",
					InvoiceDate:     "2026-03-10",
					InvoiceType:     "FT",
					SourceID:        "admin",
					SystemEntryDate: "2026-03-10T10:00:00",
					CustomerID:      "C001",
					Lines: []saft.InvoiceLine{{
						LineNumber: 1, ProductCode: "P1", ProductDescription: "Serviço",
						Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "100.00",
						TaxPointDate: "2026-03-10", Description: "Serviço", CreditAmount: "100.00",
						Tax: saft.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
					}},
					DocumentTotals: saft.InvoiceTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
				}},
			},
		},
	}
	var xmlBuf bytes.Buffer
	if err := saft.Write(&xmlBuf, af); err != nil {
		t.Fatalf("saft.Write: %v", err)
	}

	// Re-encode the XML bytes as Windows-1252 to verify raw byte fidelity through xmlBase64.
	utf8XML := strings.Replace(xmlBuf.String(), `encoding="UTF-8"`, `encoding="Windows-1252"`, 1)
	var win1252 bytes.Buffer
	for _, r := range utf8XML {
		if r < 0x100 {
			win1252.WriteByte(byte(r))
		} else {
			t.Fatalf("unexpected non-latin1 rune %U in test XML", r)
		}
	}

	resp, body := postApp("/app/saft/inspect", map[string]any{
		"xmlBase64":    base64.StdEncoding.EncodeToString(win1252.Bytes()),
		"publicKeyPEM": pubPEM,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inspect Windows-1252 SAF-T: %d %s", resp.StatusCode, body)
	}
	// Also verify raw binary DER key and raw X.509 DER .cer certificate via publicKeyBase64.
	derResp, derBody := postApp("/app/saft/inspect", map[string]any{
		"xmlBase64":       base64.StdEncoding.EncodeToString(win1252.Bytes()),
		"publicKeyBase64": base64.StdEncoding.EncodeToString(pubDER),
	})
	if derResp.StatusCode != http.StatusOK || !strings.Contains(string(derBody), `"valid":true`) {
		t.Fatalf("inspect with binary DER publicKeyBase64: %d %s", derResp.StatusCode, derBody)
	}
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "OpenGovSAFT Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed X.509 DER cert: %v", err)
	}
	certResp, certBody := postApp("/app/saft/inspect", map[string]any{
		"xmlBase64":       base64.StdEncoding.EncodeToString(win1252.Bytes()),
		"publicKeyBase64": base64.StdEncoding.EncodeToString(certDER),
	})
	if certResp.StatusCode != http.StatusOK || !strings.Contains(string(certBody), `"valid":true`) || !strings.Contains(string(certBody), `"checked":1`) {
		t.Fatalf("inspect with X.509 DER .cer publicKeyBase64: %d %s", certResp.StatusCode, certBody)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Errorf("missing security headers: cc=%q corp=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Cross-Origin-Resource-Policy"))
	}
	var report struct {
		Valid    bool                  `json:"valid"`
		Problems []saft.Problem        `json:"problems"`
		Summary  saft.Summary          `json:"summary"`
		Hashes   *saft.HashCheckResult `json:"hashes"`
	}
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if !report.Valid || report.Hashes == nil || !report.Hashes.Valid || report.Hashes.Checked != 1 {
		t.Fatalf("unexpected inspect report: %+v", report)
	}
	if report.Summary.CompanyName != "Serviços & Faturação, Lda." {
		t.Errorf("Windows-1252 CompanyName = %q, want %q", report.Summary.CompanyName, "Serviços & Faturação, Lda.")
	}

	// 2. Broken XML never leaks customer/NIF PII in response or logs.
	resp, body = postApp("/app/saft/inspect", map[string]string{
		"xml": `<AuditFile><Customer>NIF-509876543-Confidencial`,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("broken XML status = %d, want 400", resp.StatusCode)
	}
	for _, secret := range []string{"509876543", "Confidencial"} {
		if strings.Contains(string(body), secret) || strings.Contains(logBuf.String(), secret) {
			t.Errorf("broken XML leaked %q", secret)
		}
	}

	// 3. /app/saft/inspect honors the concurrency semaphore (503 when saturated).
	for i := 0; i < maxConcurrentOps; i++ {
		a.s.sem <- struct{}{}
	}
	ctxShort, cancelShort := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancelShort()
	req, _ := http.NewRequestWithContext(ctxShort, http.MethodPost, base+"/app/saft/inspect", strings.NewReader(`{"xml":"<x/>"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Saftd-App", "1")
	sResp, err := http.DefaultClient.Do(req)
	for i := 0; i < maxConcurrentOps; i++ {
		<-a.s.sem
	}
	if err != nil {
		t.Fatalf("saturated inspect request failed: %v", err)
	}
	sResp.Body.Close()
	if sResp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("saturated /app/saft/inspect status = %d, want 503", sResp.StatusCode)
	}

	// 4. /app/state must never disclose the bearer token.
	stResp, err := http.Get(base + "/app/state?n=abc123")
	if err != nil {
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	if strings.Contains(string(stBody), testToken) {
		t.Fatal("/app/state leaked bearer token")
	}

	// 5. Quit cancels context cleanly.
	resp, _ = postApp("/app/quit", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("POST /app/quit status = %d, want 200", resp.StatusCode)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("POST /app/quit did not cancel context")
	}
}

func TestAppNoteLifecycleProofOfLifeAndMCPDiscovery(t *testing.T) {
	tmp := t.TempDir()
	origDir := noteDir
	noteDir = func() (string, error) { return tmp, nil }
	t.Cleanup(func() { noteDir = origDir })

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	var out1 bytes.Buffer
	errCh1 := make(chan error, 1)
	go func() {
		errCh1 <- runApp(ctx1, slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, &out1)
	}()

	var n1 note
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		n1, err = readNote()
		if err == nil {
			if _, ok := running(context.Background(), n1); ok {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if n1.Token == "" {
		t.Fatalf("app.json note never became live; out=%s", out1.String())
	}

	if runtime.GOOS != "windows" {
		p, _ := notePath()
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("app.json perms = %04o, want 0600", perm)
		}
	}

	// Second saftd app sees running instance via HMAC proof-of-life and exits cleanly.
	var out2 bytes.Buffer
	if err := runApp(context.Background(), slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, &out2); err != nil {
		t.Fatalf("second runApp: %v", err)
	}
	if !strings.Contains(out2.String(), "já estava aberto") {
		t.Errorf("second runApp output = %q, want 'já estava aberto'", out2.String())
	}

	// Zero-config MCP relay via fromNote works across app restart.
	rctx, rcancel := context.WithCancel(context.Background())
	defer rcancel()
	cTrans, sTrans := mcp.NewInMemoryTransports()
	relayDone := make(chan error, 1)
	go func() { relayDone <- relay(rctx, fromNote, sTrans) }()
	c := mcp.NewClient(&mcp.Implementation{Name: "saftd-app-test", Version: "0"}, nil)
	cs, err := c.Connect(rctx, cTrans, nil)
	if err != nil {
		t.Fatalf("relay fromNote connect: %v", err)
	}
	res, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"})
	if err != nil || res.IsError {
		t.Fatalf("relay fromNote call 1: err=%v res=%+v", err, res)
	}

	cancel1()
	if err := <-errCh1; err != nil {
		t.Fatalf("runApp 1 exit: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "saftd", "app.json")); !os.IsNotExist(err) {
		t.Errorf("expected app.json to be removed after stop, stat err=%v", err)
	}

	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	errCh3 := make(chan error, 1)
	go func() {
		errCh3 <- runApp(ctx3, slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, io.Discard)
	}()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n3, err := readNote(); err == nil && n3.Token != n1.Token {
			if _, ok := running(context.Background(), n3); ok {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	res2, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"})
	if err != nil || res2.IsError {
		t.Fatalf("relay fromNote after restart: err=%v res=%+v", err, res2)
	}
	cs.Close()
	rcancel()
	<-relayDone
	cancel3()
	<-errCh3

	// Impostor port without HMAC proof fails and never receives the bearer token.
	var sawToken bool
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "secret-note-token") || strings.Contains(r.URL.RawQuery, "secret-note-token") {
			sawToken = true
		}
		answer(w, http.StatusOK, openState{Saftd: "fake", Proof: "wrong"})
	}))
	defer impostor.Close()
	if err := writeNote(note{URL: impostor.URL + "/mcp", Token: "secret-note-token"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fromNote(context.Background()); err == nil {
		t.Fatal("fromNote accepted impostor without valid HMAC proof")
	}
	if sawToken {
		t.Fatal("impostor received bearer token during liveness probe")
	}

	// Non-loopback --addr refused.
	if err := runApp(context.Background(), slog.New(slog.DiscardHandler), []string{"--addr", "0.0.0.0:8080", "--no-browser"}, io.Discard); err == nil {
		t.Fatal("runApp accepted non-loopback 0.0.0.0:8080")
	}

	// Busy default port falls back cleanly when --addr is omitted.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	origAddr := appAddr
	appAddr = busyLn.Addr().String()
	t.Cleanup(func() { appAddr = origAddr })
	_ = os.Remove(filepath.Join(tmp, "saftd", "app.json"))
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	errCh4 := make(chan error, 1)
	go func() {
		errCh4 <- runApp(ctx4, slog.New(slog.DiscardHandler), []string{"--no-browser"}, io.Discard)
	}()
	deadline = time.Now().Add(5 * time.Second)
	var fellBack bool
	for time.Now().Before(deadline) {
		if n4, err := readNote(); err == nil && n4.URL != "http://"+busyLn.Addr().String()+"/mcp" {
			if _, ok := running(context.Background(), n4); ok {
				fellBack = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel4()
	<-errCh4
	if !fellBack {
		t.Fatal("runApp did not fall back to a free port when default appAddr was busy")
	}
}

func TestTokenValidationURLChecksScrubbingAndRelayReconnect(t *testing.T) {
	// 1. validateToken & isPeriodicToken
	if err := validateToken(testToken); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, bad := range []string{
		"short",
		" " + testToken,
		testToken + " ",
		"aaaaaaaaaaaaaaaaaaaaaaaaaa",
		strings.Repeat("abcdef", 4),
		"valid-token-0123456789\nabc",
	} {
		if err := validateToken(bad); err == nil {
			t.Errorf("validateToken unexpectedly accepted %q", bad)
		}
	}

	// 2. checkMCPURL
	for _, okURL := range []string{"https://saft.example.com/mcp", "http://127.0.0.1:8080/mcp", "http://localhost:8080/mcp", "http://[::1]:8080/mcp"} {
		if err := checkMCPURL(okURL); err != nil {
			t.Errorf("checkMCPURL(%q) = %v, want nil", okURL, err)
		}
	}
	for _, badURL := range []string{"http://example.com/mcp", "ftp://127.0.0.1/mcp", "http:///mcp"} {
		if err := checkMCPURL(badURL); err == nil {
			t.Errorf("checkMCPURL(%q) = nil, want error", badURL)
		}
	}

	// 3. In serve mode (appMode == false), unauthenticated POST /app/saft/inspect must NOT consume s.sem.
	svc, handler := newService(testToken, slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	for i := 0; i < maxConcurrentOps; i++ {
		svc.sem <- struct{}{}
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/app/saft/inspect", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Saftd-App", "1")
	resp, err := http.DefaultClient.Do(req)
	for i := 0; i < maxConcurrentOps; i++ {
		<-svc.sem
	}
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("serve-mode POST /app/saft/inspect while sem full = %d, want 404 (not 503)", resp.StatusCode)
	}

	// 4. scrubMCPErrors blocks all SDK error echoes (duplicate case-folded Method, _meta, initialize, malformed JSON).
	for _, tc := range []struct {
		name string
		body string
	}{
		{"malformed JSON", `{"jsonrpc":"2.0", NIF-509876543`},
		{"duplicate case-folded Method", `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping","params":{"name":5,"arguments":{"xml":"NIF-509876543"}}}`},
		{"bad _meta", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"saft_validate","_meta":5,"arguments":{"xml":"NIF-509876543"}}}`},
		{"string initialize params", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":"NIF-509876543"}`},
	} {
		mreq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(tc.body))
		mreq.Header.Set("Content-Type", "application/json")
		mreq.Header.Set("Accept", "application/json, text/event-stream")
		mreq.Header.Set("Authorization", "Bearer "+testToken)
		mresp, err := http.DefaultClient.Do(mreq)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		mb, _ := io.ReadAll(mresp.Body)
		mresp.Body.Close()
		if strings.Contains(string(mb), "509876543") {
			t.Errorf("%s leaked PII in MCP response (HTTP %d): %s", tc.name, mresp.StatusCode, mb)
		}
	}

	// 4b. Map keys under initialHashes must never be echoed back in validation errors.
	ihReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/saft/verify-hashes",
		strings.NewReader(`{"xml":"<x/>","publicKeyPEM":"k","initialHashes":{"SECRET-NIF-509876543":123}}`))
	ihReq.Header.Set("Content-Type", "application/json")
	ihReq.Header.Set("Authorization", "Bearer "+testToken)
	ihResp, err := http.DefaultClient.Do(ihReq)
	if err != nil {
		t.Fatal(err)
	}
	ihBody, _ := io.ReadAll(ihResp.Body)
	ihResp.Body.Close()
	if strings.Contains(string(ihBody), "509876543") || strings.Contains(string(ihBody), "SECRET-NIF") {
		t.Errorf("initialHashes map key leaked in HTTP %d response: %s", ihResp.StatusCode, ihBody)
	}

	// 4c. Real SEP-2575 (2026-07-28) subscriptions/listen SSE streams commit headers immediately,
	// do NOT starve heavy SAF-T slots even with 4+ streams open, and cap spoofed >2 KiB listen bodies at 413.
	const sepMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	listenCtx, listenCancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer listenCancel()
	var openStreams []*http.Response
	defer func() {
		listenCancel()
		for _, r := range openStreams {
			r.Body.Close()
		}
	}()
	for i := 0; i < maxConcurrentOps+1; i++ {
		lReq, _ := http.NewRequestWithContext(listenCtx, http.MethodPost, srv.URL+"/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{`+sepMeta+`,"notifications":{"toolsListChanged":true}}}`))
		lReq.Header.Set("Content-Type", "application/json")
		lReq.Header.Set("Accept", "application/json, text/event-stream")
		lReq.Header.Set("Authorization", "Bearer "+testToken)
		lReq.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		lReq.Header.Set("Mcp-Method", "subscriptions/listen")
		lResp, err := http.DefaultClient.Do(lReq)
		if err != nil {
			t.Fatalf("subscriptions/listen #%d hung or failed: %v", i+1, err)
		}
		openStreams = append(openStreams, lResp)
		if lResp.StatusCode != http.StatusOK || !strings.HasPrefix(lResp.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("listen #%d: want 200 text/event-stream, got %d %q", i+1, lResp.StatusCode, lResp.Header.Get("Content-Type"))
		}
		sc := bufio.NewScanner(lResp.Body)
		acked := false
		for sc.Scan() {
			if strings.Contains(sc.Text(), "notifications/subscriptions/acknowledged") {
				acked = true
				break
			}
		}
		if !acked {
			t.Fatalf("listen #%d: acknowledged event not flushed before deadline: %v", i+1, sc.Err())
		}
	}
	// With maxConcurrentOps+1 open SSE streams, POST /v1/saft/validate must still succeed immediately (not 503).
	valReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/saft/validate", strings.NewReader(`{"xml":"<AuditFile/>"}`))
	valReq.Header.Set("Content-Type", "application/json")
	valReq.Header.Set("Authorization", "Bearer "+testToken)
	valResp, err := http.DefaultClient.Do(valReq)
	if err != nil {
		t.Fatalf("validate while listen streams open: %v", err)
	}
	valResp.Body.Close()
	if valResp.StatusCode == http.StatusServiceUnavailable {
		t.Fatalf("open subscriptions/listen streams starved /v1/saft/validate (HTTP 503)")
	}
	// Spoofed >2 KiB body with Mcp-Method: subscriptions/listen must be rejected with 413.
	bigListenReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"pad":"`+strings.Repeat("a", mcpListenMaxBody+64)+`"}`))
	bigListenReq.Header.Set("Content-Type", "application/json")
	bigListenReq.Header.Set("Accept", "application/json, text/event-stream")
	bigListenReq.Header.Set("Authorization", "Bearer "+testToken)
	bigListenReq.Header.Set("Mcp-Method", "subscriptions/listen")
	bigListenResp, err := http.DefaultClient.Do(bigListenReq)
	if err != nil {
		t.Fatal(err)
	}
	bigListenResp.Body.Close()
	if bigListenResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized subscriptions/listen status = %d, want 413", bigListenResp.StatusCode)
	}
	listenCancel()
	for _, r := range openStreams {
		r.Body.Close()
	}
	openStreams = nil

	// 4d. 4xx JSON-RPC protocol negotiation (-32022) preserves 400 application/json, 64-bit id, and data.supported while scrubbing data.requested.
	badVer := "2099-NIF-509876543"
	negReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+badVer+`"}}}`))
	negReq.Header.Set("Content-Type", "application/json")
	negReq.Header.Set("Accept", "application/json, text/event-stream")
	negReq.Header.Set("Mcp-Protocol-Version", badVer)
	negReq.Header.Set("Mcp-Method", "tools/list")
	negReq.Header.Set("Authorization", "Bearer "+testToken)
	negResp, err := http.DefaultClient.Do(negReq)
	if err != nil {
		t.Fatalf("-32022 request: %v", err)
	}
	negBody, _ := io.ReadAll(negResp.Body)
	negResp.Body.Close()
	if negResp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(negResp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("-32022: want 400 application/json, got %d %q: %s", negResp.StatusCode, negResp.Header.Get("Content-Type"), negBody)
	}
	if strings.Contains(string(negBody), "509876543") {
		t.Fatalf("-32022 leaked requested version: %s", negBody)
	}
	if !strings.Contains(string(negBody), `"id":9007199254740993`) {
		t.Fatalf("-32022 lost 64-bit id: %s", negBody)
	}
	var negMsg struct {
		Error struct {
			Code int                        `json:"code"`
			Data map[string]json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(negBody, &negMsg); err != nil || negMsg.Error.Code != -32022 {
		t.Fatalf("-32022 bad JSON-RPC error: err=%v body=%s", err, negBody)
	}
	if _, ok := negMsg.Error.Data["supported"]; !ok {
		t.Fatalf("-32022 dropped data.supported: %s", negBody)
	}
	if _, ok := negMsg.Error.Data["requested"]; ok {
		t.Fatalf("-32022 kept data.requested: %s", negBody)
	}

	// 5. Gated stateful relay reconnect & cur == nil outage recovery.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	var rejectInit atomic.Bool
	sTmp, _ := newService(testToken, slog.New(slog.DiscardHandler))
	shortMCP := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return sTmp.mcp }, &mcp.StreamableHTTPOptions{
		MaxRequestBodyBytes: mcpMaxBody,
		SessionTimeout:      150 * time.Millisecond,
	})
	gated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rejectInit.Load() && r.Header.Get("Mcp-Session-Id") == "" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		shortMCP.ServeHTTP(w, r)
	})
	hs := &http.Server{Handler: sTmp.requireToken(gated)}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	rctx, rcancel := context.WithCancel(context.Background())
	defer rcancel()
	cT, sT := mcp.NewInMemoryTransports()
	done := make(chan error, 1)
	go func() { done <- relay(rctx, at("http://"+addr, testToken), sT) }()
	mc := mcp.NewClient(&mcp.Implementation{Name: "saftd-recon", Version: "0"}, nil)
	cs, err := mc.Connect(rctx, cT, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r1, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"}); err != nil || r1.IsError {
		t.Fatalf("call 1: err=%v res=%+v", err, r1)
	}
	time.Sleep(300 * time.Millisecond)
	rejectInit.Store(true)
	if _, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"}); err == nil {
		t.Fatal("expected error on expired session + rejected init")
	}
	if _, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"}); err == nil {
		t.Fatal("expected error while cs == nil")
	}
	rejectInit.Store(false)
	if r3, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "saft_list_codes"}); err != nil || r3.IsError {
		t.Fatalf("recovery from nil session failed: err=%v res=%+v", err, r3)
	}
	cs.Close()
	rcancel()
	<-done
}
