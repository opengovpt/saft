package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/opengovpt/saft"
)

//go:embed page/index.html page/app.css page/app.js
var pageFiles embed.FS

// appInspectMaxBody caps JSON requests to /app/saft/inspect so up to 16 MiB of raw SAF-T XML
// (UTF-8, Windows-1252, ISO-8859-1 or ISO-8859-15) can be transmitted base64-encoded without corruption.
const appInspectMaxBody = 22 << 20

type app struct {
	s    *service
	log  *slog.Logger
	quit context.CancelFunc
}

var appAddr = "127.0.0.1:8080"

func runApp(ctx context.Context, log *slog.Logger, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	addr := fs.String("addr", appAddr, "where to listen, on this computer only; when omitted and busy, picks a free port")
	noBrowser := fs.Bool("no-browser", false, "do not open the page: print its address only")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return &exitError{code: 2, err: errors.New("app takes no positional arguments")}
	}
	if host, _, err := net.SplitHostPort(*addr); err != nil || !loopback(host) {
		return &exitError{code: 2, err: errors.New("saftd app listens only on this computer, such as 127.0.0.1:8080; to serve a network, use saftd serve behind TLS")}
	}
	_ = os.Unsetenv("SAFTD_TOKEN")

	show := func(said, page string) {
		if *noBrowser {
			fmt.Fprintf(out, "\nsaftd: %s em %s, só neste computador. Abra esse endereço no seu navegador.\n", said, page)
			return
		}
		fmt.Fprintf(out, "\nsaftd: %s em %s, só neste computador. A página abre no seu navegador; se não abrir, abra esse endereço.\n", said, page)
		if err := openBrowser(page); err != nil {
			log.Warn("could not open the browser", "err", err.Error())
		}
	}

	if n, err := readNote(); err == nil {
		if page, ok := running(ctx, n); ok {
			show("já estava aberto", page)
			return nil
		}
	}

	ctx, quit := context.WithCancel(ctx)
	defer quit()
	s, h := newService(secret(), log)
	s.appMode = true
	a := &app{s: s, log: log, quit: quit}
	a.routes()

	ln, err := net.Listen("tcp", *addr)
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "addr" })
	if err != nil && !given {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	at := ln.Addr().String()
	if err := writeNote(note{URL: "http://" + at + "/mcp", Token: s.token}); err != nil {
		log.Warn("AIs on this computer will not find saftd", "err", err.Error())
	}
	defer removeNote(s.token)

	show("está aberto", "http://"+at+"/")
	fmt.Fprint(out, "Para terminar, feche esta janela ou escolha «Terminar o saftd» na página.\n\n")
	return serveOn(ctx, log, ln, a.local(h))
}

func secret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (a *app) local(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		foreign := !loopback(host)
		for _, origin := range r.Header.Values("Origin") {
			foreign = foreign || origin != "http://"+r.Host
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			if strings.HasPrefix(r.URL.Path, "/app/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				foreign = true
			}
		}
		if foreign {
			a.log.Warn("refused a request that was not this computer's own", "method", r.Method, "path", r.URL.Path)
			http.Error(w, "saftd app answers only this computer", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func openBrowser(address string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	case "darwin":
		cmd = exec.Command("open", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

const pagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type (
	openState struct {
		Saftd   string `json:"saftd"`
		Program string `json:"program"`
		Proof   string `json:"proof,omitempty"`
	}
	appError struct {
		Detail string `json:"detail"`
	}
)

func (a *app) routes() {
	file := func(pattern, name, contentType string) {
		b, err := pageFiles.ReadFile("page/" + name)
		if err != nil {
			panic(err)
		}
		a.s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Type", contentType)
			h.Set("Content-Security-Policy", pagePolicy)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Cache-Control", "no-store")
			_, _ = w.Write(b)
		})
	}
	file("GET /{$}", "index.html", "text/html; charset=utf-8")
	file("GET /app.css", "app.css", "text/css; charset=utf-8")
	file("GET /app.js", "app.js", "text/javascript; charset=utf-8")

	a.s.mux.HandleFunc("GET /app/state", func(w http.ResponseWriter, r *http.Request) {
		st := openState{Saftd: version(), Program: program()}
		if n := r.URL.Query().Get("n"); n != "" && len(n) <= 64 {
			st.Proof = proof(a.s.token, n)
		}
		answer(w, http.StatusOK, st)
	})
	a.s.mux.HandleFunc("POST /app/saft/inspect", a.inspectSAFT)
	a.s.mux.HandleFunc("POST /app/quit", a.handleQuit)

	a.s.unlogged = func(r *http.Request) bool {
		return r.Method == http.MethodGet && r.URL.Path == "/app/state"
	}
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *app) requireAppJSON(w http.ResponseWriter, r *http.Request) bool {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		answer(w, http.StatusUnsupportedMediaType, appError{Detail: "JSON request body required"})
		return false
	}
	if r.Header.Get("X-Saftd-App") != "1" {
		answer(w, http.StatusForbidden, appError{Detail: "missing app header"})
		return false
	}
	return true
}

func decodeAppJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			answer(w, http.StatusRequestEntityTooLarge, appError{Detail: "request body too large"})
			return false
		}
		answer(w, http.StatusBadRequest, appError{Detail: "invalid JSON input"})
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		answer(w, http.StatusBadRequest, appError{Detail: "invalid JSON input"})
		return false
	}
	return true
}

func (a *app) inspectSAFT(w http.ResponseWriter, r *http.Request) {
	if !a.requireAppJSON(w, r) {
		return
	}
	var in struct {
		XMLBase64               string            `json:"xmlBase64,omitempty"`
		XML                     string            `json:"xml,omitempty"`
		PublicKeyPEM            string            `json:"publicKeyPEM,omitempty"`
		PublicKeyBase64         string            `json:"publicKeyBase64,omitempty"`
		AdditionalPublicKeysPEM []string          `json:"additionalPublicKeysPEM,omitempty"`
		InitialHashes           map[string]string `json:"initialHashes,omitempty"`
		AllowUncertified        bool              `json:"allowUncertified,omitempty"`
	}
	if !decodeAppJSON(w, r, appInspectMaxBody, &in) {
		return
	}

	var rawXML []byte
	switch {
	case in.XMLBase64 != "":
		var err error
		rawXML, err = base64.StdEncoding.DecodeString(in.XMLBase64)
		in.XMLBase64 = "" // release base64 copy before parsing & hashing
		if err != nil {
			answer(w, http.StatusBadRequest, appError{Detail: "invalid base64 XML payload"})
			return
		}
	case in.XML != "":
		rawXML = []byte(in.XML)
		in.XML = ""
	default:
		answer(w, http.StatusBadRequest, appError{Detail: "SAF-T XML document is required"})
		return
	}
	if len(rawXML) > maxBody {
		answer(w, http.StatusRequestEntityTooLarge, appError{Detail: "SAF-T XML exceeds 16 MiB page limit"})
		return
	}

	var pubBytes []byte
	switch {
	case strings.TrimSpace(in.PublicKeyBase64) != "":
		var err error
		pubBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(in.PublicKeyBase64))
		if err != nil {
			answer(w, http.StatusUnprocessableEntity, appError{Detail: "invalid base64 RSA public key"})
			return
		}
	case strings.TrimSpace(in.PublicKeyPEM) != "":
		pubBytes = []byte(in.PublicKeyPEM)
	}

	var pub *rsa.PublicKey
	var addKeys []*rsa.PublicKey
	if len(pubBytes) > 0 {
		var err error
		pub, err = saft.ParseRSAPublicKey(pubBytes)
		if err != nil {
			answer(w, http.StatusUnprocessableEntity, appError{Detail: "invalid RSA public key (PEM or DER)"})
			return
		}
		if len(in.AdditionalPublicKeysPEM) > saft.MaxAdditionalKeys {
			answer(w, http.StatusUnprocessableEntity, appError{Detail: "too many additional RSA public keys (maximum 32)"})
			return
		}
		for _, kpem := range in.AdditionalPublicKeysPEM {
			ak, err := saft.ParseRSAPublicKey([]byte(kpem))
			if err != nil || ak.N == nil || ak.N.BitLen() != 1024 {
				answer(w, http.StatusUnprocessableEntity, appError{Detail: "invalid additional 1024-bit RSA public key PEM"})
				return
			}
			addKeys = append(addKeys, ak)
		}
	} else if len(in.InitialHashes) > 0 || in.AllowUncertified || len(in.AdditionalPublicKeysPEM) > 0 {
		answer(w, http.StatusUnprocessableEntity, appError{Detail: "RSA public key is required when hash options are set"})
		return
	}

	ctx := r.Context()
	af, err := readSAFT(ctx, bytes.NewReader(rawXML), maxBody)
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled):
			answer(w, http.StatusBadRequest, appError{Detail: "request canceled"})
		case errors.Is(err, saft.ErrTooLarge):
			answer(w, http.StatusRequestEntityTooLarge, appError{Detail: "SAF-T XML exceeds 16 MiB page limit"})
		case errors.Is(err, saft.ErrMalformedXML) && strings.Contains(err.Error(), "unsupported XML character encoding"):
			answer(w, http.StatusBadRequest, appError{Detail: "unsupported XML character encoding"})
		default:
			answer(w, http.StatusBadRequest, appError{Detail: "invalid SAF-T XML: malformed syntax or structure"})
		}
		return
	}

	problems := []saft.Problem{}
	if err := af.Check(); err != nil {
		var ps saft.Problems
		if errors.As(err, &ps) {
			problems = ps
		} else {
			problems = []saft.Problem{{Message: "SAF-T validation failed"}}
		}
	}
	summary := saft.Summarize(af)

	var hashes *saft.HashCheckResult
	hashesOK := true
	if pub != nil {
		hr := saft.VerifyHashesContext(ctx, af, pub, saft.VerifyHashesOptions{
			InitialHashes:    in.InitialHashes,
			AllowUncertified: in.AllowUncertified,
			AdditionalKeys:   addKeys,
		})
		if ctx.Err() != nil {
			answer(w, http.StatusBadRequest, appError{Detail: "request canceled"})
			return
		}
		hashes = &hr
		hashesOK = hr.Valid
	}

	answer(w, http.StatusOK, struct {
		Valid                bool                  `json:"valid"`
		Problems             []saft.Problem        `json:"problems"`
		ReconciliationIssues []saft.Problem        `json:"reconciliationIssues"`
		Summary              saft.Summary          `json:"summary"`
		Hashes               *saft.HashCheckResult `json:"hashes,omitempty"`
	}{
		Valid:                len(problems) == 0 && len(summary.ReconciliationIssues) == 0 && hashesOK,
		Problems:             problems,
		ReconciliationIssues: summary.ReconciliationIssues,
		Summary:              summary,
		Hashes:               hashes,
	})
}

func (a *app) handleQuit(w http.ResponseWriter, r *http.Request) {
	if !a.requireAppJSON(w, r) {
		return
	}
	var empty struct{}
	if !decodeAppJSON(w, r, 1<<10, &empty) {
		return
	}
	a.quit()
	answer(w, http.StatusOK, struct{}{})
}

func program() string {
	p, err := os.Executable()
	if err != nil {
		return "saftd"
	}
	if q, err := filepath.EvalSymlinks(p); err == nil {
		p = q
	}
	return p
}

type note struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

var noteDir = os.UserConfigDir

func notePath() (string, error) {
	dir, err := noteDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "saftd", "app.json"), nil
}

func writeNote(n note) error {
	p, err := notePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	_ = os.Remove(p)
	return os.WriteFile(p, b, 0o600)
}

func readNote() (note, error) {
	var n note
	p, err := notePath()
	if err != nil {
		return n, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return n, err
	}
	if json.Unmarshal(b, &n) == nil && n.Token != "" {
		if u, err := url.Parse(n.URL); err == nil &&
			u.Scheme == "http" &&
			u.User == nil &&
			u.RawQuery == "" &&
			u.Fragment == "" &&
			loopback(u.Hostname()) &&
			u.Path == "/mcp" {
			return n, nil
		}
	}
	return note{}, errors.New("saftd app's note is not readable")
}

func removeNote(token string) {
	if n, err := readNote(); err != nil || n.Token != token {
		return
	}
	if p, err := notePath(); err == nil {
		_ = os.Remove(p)
	}
}

var noteHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func running(ctx context.Context, n note) (page string, ok bool) {
	base := strings.TrimSuffix(n.URL, "/mcp")
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	number := secret()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/app/state?n="+number, nil)
	if err != nil {
		return "", false
	}
	resp, err := noteHTTPClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var st openState
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&st) != nil ||
		!hmac.Equal([]byte(st.Proof), []byte(proof(n.Token, number))) {
		return "", false
	}
	return base + "/", true
}

func proof(token, number string) string {
	m := hmac.New(sha256.New, []byte(token))
	_, _ = m.Write([]byte("saftd app\n" + number))
	return hex.EncodeToString(m.Sum(nil))
}
