// Command saftd exposes Portugal's SAF-T (PT) 1.04_01 (Portaria n.º 302/2016) library as a
// local browser app, an HTTP API (OpenAPI 3.1/3.0.3), an MCP server, and a local CLI auditor.
//
//	saftd app      on your own computer: serve the API and open saftd's page in your browser to
//	               validate, reconcile, summarize, and verify hashes locally; running saftd alone does the same
//	saftd serve    serve the HTTP API and MCP endpoint (/mcp)
//	saftd openapi  print the OpenAPI document (3.1, or 3.0.3 with --3.0)
//	saftd mcp      relay a running saftd's MCP tools over stdin/stdout (finds saftd app automatically)
//	saftd check    validate, reconcile, optionally verify RSA-SHA1 hashes, and summarize a SAF-T XML file
//	saftd version  print saftd's version
package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/saft"
)

// exitError carries an explicit process exit code (1 = SAF-T validation failed, 2 = usage/operational error).
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// With no command (e.g. double-clicking the downloaded binary), saftd runs as saftd app.
	cmd, args := "app", []string(nil)
	if len(os.Args) > 1 {
		cmd, args = os.Args[1], os.Args[2:]
	}
	ctx, stop := untilAskedToEnd(context.Background())
	defer stop()

	var err error
	switch cmd {
	case "app":
		err = runApp(ctx, log, args, os.Stderr)
	case "serve":
		err = serve(ctx, log, args)
	case "openapi":
		err = openapi(args)
	case "mcp":
		err = stdio(ctx, args)
	case "check":
		err = runCheck(ctx, args)
	case "version", "--version":
		fmt.Printf("saftd %s\n", version())
	default:
		err = &exitError{code: 2, err: fmt.Errorf("unknown command %q: saftd app | serve | openapi | mcp | check | version", cmd)}
	}
	if err != nil {
		code := 2
		var ee *exitError
		if errors.As(err, &ee) {
			code = ee.code
		}
		log.Error(err.Error())
		os.Exit(code)
	}
}

func untilAskedToEnd(ctx context.Context) (context.Context, context.CancelFunc) {
	asks := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		asks = append(asks, syscall.SIGHUP)
	}
	return signal.NotifyContext(ctx, asks...)
}

func validateToken(token string) error {
	if len(token) < 24 {
		return errors.New("set SAFTD_TOKEN to at least 24 characters (openssl rand -hex 24)")
	}
	if strings.TrimSpace(token) != token {
		return errors.New("SAFTD_TOKEN must not start or end with whitespace")
	}
	distinct := map[rune]struct{}{}
	for _, r := range token {
		if r < 0x20 || r == 0x7f {
			return errors.New("SAFTD_TOKEN must not contain control characters")
		}
		distinct[r] = struct{}{}
	}
	if len(distinct) < 8 || isPeriodicToken(token) {
		return errors.New("SAFTD_TOKEN is too weak (use openssl rand -hex 24)")
	}
	return nil
}

func isPeriodicToken(s string) bool {
	for p := 1; p <= len(s)/2 && p <= 8; p++ {
		if len(s)%p != 0 {
			continue
		}
		if strings.Repeat(s[:p], len(s)/p) == s {
			return true
		}
	}
	return false
}

func serve(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on (use TLS proxy for non-loopback)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return &exitError{code: 2, err: errors.New("serve takes no positional arguments")}
	}

	token := os.Getenv("SAFTD_TOKEN")
	_ = os.Unsetenv("SAFTD_TOKEN")
	if err := validateToken(token); err != nil {
		return &exitError{code: 2, err: err}
	}
	if host, _, err := net.SplitHostPort(*addr); err != nil || !loopback(host) {
		log.Warn("binding non-loopback address over plain HTTP; place TLS in front for remote callers", "addr", *addr)
	}
	_, h := newService(token, log)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	return serveOn(ctx, log, ln, h)
}

func serveOn(ctx context.Context, log *slog.Logger, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.Info("listening", "addr", ln.Addr().String())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func openapi(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ExitOnError)
	v30 := fs.Bool("3.0", false, "write OpenAPI 3.0.3 instead of 3.1")
	server := fs.String("server", "", "saftd's public URL for the OpenAPI servers block")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return &exitError{code: 2, err: errors.New("openapi takes no positional arguments")}
	}

	s, _ := newService("token", slog.New(slog.DiscardHandler))
	if *server != "" {
		s.api.OpenAPI().Servers = []*huma.Server{{URL: *server}}
	}
	var b []byte
	var err error
	if *v30 {
		b, err = s.api.OpenAPI().Downgrade()
	} else {
		b, err = json.Marshal(s.api.OpenAPI())
	}
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return err
	}
	out.WriteByte('\n')
	_, err = os.Stdout.Write(out.Bytes())
	return err
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	pubPath := fs.String("pub", "", "optional PEM/DER RSA public key to verify Portaria 363/2010 hash chains")
	var addPubPaths stringSliceFlag
	fs.Var(&addPubPaths, "additional-pub", "optional originating-software RSA public key PEM/DER for integrated SourceBilling='I' documents (repeatable; requires --pub)")
	anchorsPath := fs.String("initial-hashes", "", "optional JSON file mapping '<Type> <Series>' to prior-document anchor Hash (requires --pub)")
	allowUncertFlag := fs.Bool("allow-uncertified", false, "explicitly allow Hash='0' documents to be skipped before signed documents (requires --pub)")
	maxBytes := fs.Int64("max-bytes", saft.DefaultMaxReadBytes, "maximum XML input size in bytes")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return &exitError{code: 2, err: errors.New("usage: saftd check [--pub key.pem] [--additional-pub key.pem] [--initial-hashes anchors.json] [--allow-uncertified] [--max-bytes N] <file.xml | ->")}
	}
	if *maxBytes <= 0 {
		return &exitError{code: 2, err: errors.New("--max-bytes must be positive")}
	}
	if *anchorsPath != "" && *pubPath == "" {
		return &exitError{code: 2, err: errors.New("--initial-hashes requires --pub")}
	}
	if *allowUncertFlag && *pubPath == "" {
		return &exitError{code: 2, err: errors.New("--allow-uncertified requires --pub")}
	}
	if len(addPubPaths) > 0 && *pubPath == "" {
		return &exitError{code: 2, err: errors.New("--additional-pub requires --pub")}
	}

	var r io.Reader
	if fs.Arg(0) == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return &exitError{code: 2, err: err}
		}
		defer f.Close()
		r = f
	}

	af, err := readSAFT(ctx, r, *maxBytes)
	if err != nil {
		if errors.Is(err, saft.ErrTooLarge) {
			return &exitError{code: 2, err: fmt.Errorf("%w (pass --max-bytes with a larger byte limit)", err)}
		}
		return &exitError{code: 2, err: err}
	}
	if err := ctx.Err(); err != nil {
		return &exitError{code: 2, err: err}
	}
	report := struct {
		Valid    bool                  `json:"valid"`
		Problems []saft.Problem        `json:"problems"`
		Hashes   *saft.HashCheckResult `json:"hashes,omitempty"`
		Summary  saft.Summary          `json:"summary"`
	}{
		Problems: []saft.Problem{},
		Summary:  saft.Summarize(af),
	}
	if err := af.Check(); err != nil {
		var ps saft.Problems
		if errors.As(err, &ps) {
			report.Problems = ps
		} else {
			report.Problems = []saft.Problem{{Message: err.Error()}}
		}
	}
	if err := ctx.Err(); err != nil {
		return &exitError{code: 2, err: err}
	}
	hashesOK := true
	if *pubPath != "" {
		raw, err := os.ReadFile(*pubPath)
		if err != nil {
			return &exitError{code: 2, err: err}
		}
		pub, err := saft.ParseRSAPublicKey(raw)
		if err != nil {
			return &exitError{code: 2, err: err}
		}
		var initialHashes map[string]string
		if *anchorsPath != "" {
			rawAnchors, err := os.ReadFile(*anchorsPath)
			if err != nil {
				return &exitError{code: 2, err: err}
			}
			if err := json.Unmarshal(rawAnchors, &initialHashes); err != nil {
				return &exitError{code: 2, err: fmt.Errorf("parse --initial-hashes JSON: %w", err)}
			}
		}
		var addKeys []*rsa.PublicKey
		for _, p := range addPubPaths {
			rawAdd, err := os.ReadFile(p)
			if err != nil {
				return &exitError{code: 2, err: err}
			}
			ak, err := saft.ParseRSAPublicKey(rawAdd)
			if err != nil {
				return &exitError{code: 2, err: fmt.Errorf("parse --additional-pub %s: %w", p, err)}
			}
			addKeys = append(addKeys, ak)
		}
		opts := saft.VerifyHashesOptions{
			InitialHashes:    initialHashes,
			AllowUncertified: *allowUncertFlag,
			AdditionalKeys:   addKeys,
		}
		hr := saft.VerifyHashesContext(ctx, af, pub, opts)
		if err := ctx.Err(); err != nil {
			return &exitError{code: 2, err: err}
		}
		report.Hashes = &hr
		hashesOK = hr.Valid
	}
	report.Valid = len(report.Problems) == 0 && len(report.Summary.ReconciliationIssues) == 0 && hashesOK
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return &exitError{code: 2, err: err}
	}
	if !report.Valid {
		return &exitError{code: 1, err: errors.New("SAF-T validation failed")}
	}
	return nil
}
