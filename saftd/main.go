// Command saftd exposes Portugal's SAF-T (PT) 1.04_01 (Portaria n.º 302/2016) library as an
// HTTP API (OpenAPI 3.1/3.0.3), an MCP server, and a local CLI auditor.
//
//	saftd serve    serve the HTTP API and MCP endpoint (/mcp)
//	saftd openapi  print the OpenAPI document (3.1, or 3.0.3 with --3.0)
//	saftd mcp      relay a running saftd's MCP tools over stdin/stdout
//	saftd check    validate, reconcile, optionally verify RSA-SHA1 hashes, and summarize a SAF-T XML file
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/saft"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		log.Error("usage: saftd serve | openapi | mcp | check")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, log, args)
	case "openapi":
		err = openapi(args)
	case "mcp":
		err = stdio(ctx, args)
	case "check":
		err = runCheck(args)
	default:
		err = fmt.Errorf("unknown command %q: saftd serve | openapi | mcp | check", cmd)
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func serve(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	_ = fs.Parse(args)

	token := os.Getenv("SAFTD_TOKEN")
	_ = os.Unsetenv("SAFTD_TOKEN")
	if len(token) < 24 {
		return errors.New("set SAFTD_TOKEN to at least 24 characters (openssl rand -hex 24)")
	}
	_, h := newService(token, log)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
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

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	pubPath := fs.String("pub", "", "optional PEM/DER RSA public key to verify Portaria 363/2010 hash chains")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: saftd check [--pub key.pem] <file.xml>")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()

	af, err := saft.Read(f)
	if err != nil {
		return err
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
	hashesOK := true
	if *pubPath != "" {
		raw, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		pub, err := saft.ParseRSAPublicKey(raw)
		if err != nil {
			return err
		}
		hr := saft.VerifyHashes(af, pub)
		report.Hashes = &hr
		hashesOK = hr.Valid
	}
	report.Valid = len(report.Problems) == 0 && len(report.Summary.ReconciliationIssues) == 0 && hashesOK
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if !report.Valid {
		return errors.New("SAF-T validation failed")
	}
	return nil
}
