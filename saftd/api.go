package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"runtime/debug"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/saft"
)

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

const instructions = `These tools inspect, validate, summarize, build and verify Portugal's SAF-T (PT) 1.04_01 (Portaria n.º 302/2016) XML audit files.

All operations run locally and never transmit data to AT or any external service. Use saft_list_codes and saft_get_list to inspect official SAF-T (PT) code tables (tax accounting bases, VAT exemption M-codes, document types, payment mechanisms). Use saft_validate to check XSD structure, XSD 1.1 assertions, keyref integrity and header-total reconciliation. Use saft_summarize for exact rational-arithmetic VAT and document totals. Use saft_verify_hashes with the billing software's RSA public key to verify Portaria n.º 363/2010 signature chains.

SAF-T files contain sensitive company ledgers, NIFs and customer records: show the user only what their task needs.`

// maxBody caps HTTP JSON requests at 16 MiB. Over /mcp, the MCP Streamable HTTP
// transport enforces its own 4 MiB ceiling, and the tool handler additionally enforces maxBody.
const (
	maxBody          = 16 << 20
	maxConcurrentOps = 4
)

// Never echo input values, unexpected property keys, or raw JSON decode errors
// (may contain NIFs, customer names, or full SAF-T XML).
func init() {
	huma.DefaultArrayNullable = false
	newError := huma.NewError
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		for i, e := range errs {
			var d *huma.ErrorDetail
			if errors.As(e, &d) {
				d.Value = nil
				if d.Message == "unexpected property" {
					d.Location = "body"
				} else if isJSONDecodeError(d.Message) {
					d.Message = "invalid JSON input"
				}
			} else if e != nil && isJSONDecodeError(e.Error()) {
				errs[i] = &huma.ErrorDetail{Location: "body", Message: "invalid JSON input"}
			}
		}
		if isJSONDecodeError(msg) {
			msg = "invalid JSON input"
		}
		return newError(status, msg, errs...)
	}
}

func isJSONDecodeError(s string) bool {
	return strings.HasPrefix(s, "json:") ||
		strings.Contains(s, "cannot unmarshal") ||
		strings.Contains(s, "invalid character") ||
		strings.Contains(s, "invalid escape") ||
		strings.Contains(s, "unexpected end of JSON") ||
		strings.Contains(s, "unexpected EOF")
}

type service struct {
	token    string
	sem      chan struct{}
	mcpSem   chan struct{}
	mux      *http.ServeMux
	unlogged func(*http.Request) bool
	api      huma.API
	mcp      *mcp.Server
	log      *slog.Logger
}

func (s *service) acquireSlot(ctx context.Context) (func(), error) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, huma.Error503ServiceUnavailable("saftd is busy processing concurrent SAF-T requests; retry shortly")
	}
}

func newService(token string, log *slog.Logger) (*service, http.Handler) {
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("saftd", version())
	cfg.Info.Description = "Local HTTP API (OpenAPI) and MCP server for Portugal's SAF-T (PT) 1.04_01 (Portaria n.º 302/2016): validate XML, reconcile totals, summarize VAT, verify Portaria n.º 363/2010 RSA-SHA1 hash chains, and build schema-valid SAF-T files."
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer": {Type: "http", Scheme: "bearer"},
	}
	cfg.Security = []map[string][]string{{"bearer": {}}}
	api := humago.New(mux, cfg)

	s := &service{
		token:  token,
		sem:    make(chan struct{}, maxConcurrentOps),
		mcpSem: make(chan struct{}, maxConcurrentOps),
		mux:    mux,
		api:    api,
		mcp: mcp.NewServer(&mcp.Implementation{Name: "saftd", Version: version()},
			&mcp.ServerOptions{Instructions: instructions}),
		log: log,
	}

	s.api.UseMiddleware(s.authMiddleware)
	s.registerRoutes()

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		PropagateRequestCancellation: true,
	})
	mux.Handle("/mcp", s.requireToken(validateMCPJSONBody(mcpHandler)))

	return s, s.logging(s.limitConcurrency(mux))
}

// limitConcurrency acquires a semaphore slot BEFORE Huma, /app/saft/inspect, or the MCP handler reads
// multi-megabyte request bodies into memory, bounding concurrent memory under request floods.
func (s *service) limitConcurrency(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heavyAPI := r.Method == http.MethodPost &&
			(strings.HasPrefix(r.URL.Path, "/v1/saft/") || r.URL.Path == "/mcp") &&
			tokenMatch(bearerToken(r.Header.Get("Authorization")), s.token)
		heavyApp := r.Method == http.MethodPost &&
			r.URL.Path == "/app/saft/inspect" &&
			r.Header.Get("X-Saftd-App") == "1"
		if heavyAPI || heavyApp {
			release, err := s.acquireSlot(r.Context())
			if err != nil {
				if r.Context().Err() != nil {
					http.Error(w, "request canceled", http.StatusRequestTimeout)
					return
				}
				w.Header().Set("Content-Type", "application/problem+json")
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"title":"Service Unavailable","status":503,"detail":"saftd is busy processing concurrent SAF-T requests; retry shortly"}`))
				return
			}
			defer release()
		}
		next.ServeHTTP(w, r)
	})
}

func validateMCPJSONBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.Body != nil {
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			if err != nil {
				http.Error(w, "invalid request body", http.StatusBadRequest)
				return
			}
			if int64(len(raw)) > maxBody {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if !validMCPPayload(raw) {
				http.Error(w, "invalid JSON-RPC request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		next.ServeHTTP(w, r)
	})
}

func validMCPPayload(raw []byte) bool {
	if !json.Valid(raw) {
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '[' {
		var msgs []json.RawMessage
		if err := json.Unmarshal(trimmed, &msgs); err != nil || len(msgs) == 0 {
			return false
		}
		for _, m := range msgs {
			if !validMCPMessage(m) {
				return false
			}
		}
		return true
	}
	return validMCPMessage(trimmed)
}

func validMCPMessage(msg []byte) bool {
	trimmed := bytes.TrimSpace(msg)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var env struct {
		Method json.RawMessage `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return false
	}
	if len(env.Method) == 0 {
		return true
	}
	var method string
	if err := json.Unmarshal(env.Method, &method); err != nil {
		return false
	}
	if method == "tools/call" {
		pTrim := bytes.TrimSpace(env.Params)
		if len(pTrim) == 0 || pTrim[0] != '{' {
			return false
		}
		var p struct {
			Name      json.RawMessage `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(pTrim, &p); err != nil {
			return false
		}
		var name string
		if len(p.Name) == 0 || json.Unmarshal(p.Name, &name) != nil || name == "" {
			return false
		}
		if len(p.Arguments) > 0 {
			aTrim := bytes.TrimSpace(p.Arguments)
			if string(aTrim) != "null" && (len(aTrim) == 0 || aTrim[0] != '{') {
				return false
			}
		}
	}
	return true
}

func (s *service) authMiddleware(ctx huma.Context, next func(huma.Context)) {
	if ctx.Operation() == nil {
		next(ctx)
		return
	}
	if !tokenMatch(bearerToken(ctx.Header("Authorization")), s.token) {
		ctx.SetHeader("WWW-Authenticate", `Bearer realm="saftd"`)
		huma.WriteErr(s.api, ctx, http.StatusUnauthorized, "valid bearer token required")
		return
	}
	next(ctx)
}

func (s *service) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !tokenMatch(bearerToken(r.Header.Get("Authorization")), s.token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="saftd"`)
			http.Error(w, "valid bearer token required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *service) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		if s.unlogged != nil && s.unlogged(r) && rw.status < 400 {
			return
		}
		s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rw.status, "dur", time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func bearerToken(hdr string) string {
	const prefix = "bearer "
	if len(hdr) < len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(hdr[len(prefix):])
}

func tokenMatch(got, want string) bool {
	if want == "" {
		return false
	}
	gh := sha256.Sum256([]byte(got))
	wh := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gh[:], wh[:]) == 1
}

func add[I, O any](s *service, op huma.Operation, run func(context.Context, *I) (*O, error)) {
	op.MaxBodyBytes = maxBody
	huma.Register(s.api, op, func(ctx context.Context, in *I) (*O, error) {
		out, err := run(ctx, in)
		return out, s.httpError(err)
	})

	t := reflect.TypeFor[I]()
	body, hasBody := t.FieldByName("Body")
	if hasBody {
		t = body.Type
	}
	reg := s.api.OpenAPI().Components.Schemas
	inHint, outHint := op.OperationID+"Request", op.OperationID+"Response"
	rules := reg.Schema(t, false, inHint)
	result, _ := reflect.TypeFor[O]().FieldByName("Body")

	destructive, openWorld := false, false
	inSchema := inlineSchema(reg, t, inHint)
	stripReadOnlyProps(inSchema)
	s.mcp.AddTool(&mcp.Tool{
		Name:         "saft_" + strings.ReplaceAll(op.OperationID, "-", "_"),
		Title:        op.Summary,
		Description:  op.Description,
		InputSchema:  inSchema,
		OutputSchema: inlineSchema(reg, result.Type, outHint),
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: &destructive,
			OpenWorldHint:   &openWorld,
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// Non-blocking execution gate BEFORE decoding arguments so disconnected MCP clients
		// cannot bypass the concurrency ceiling or queue decoded 4 MiB payloads in memory.
		select {
		case s.mcpSem <- struct{}{}:
			defer func() { <-s.mcpSem }()
		default:
			return toolError(huma.Error503ServiceUnavailable("saftd is busy processing concurrent MCP requests; retry shortly")), nil
		}
		in := new(I)
		target := any(in)
		if hasBody {
			target = reflect.ValueOf(in).Elem().FieldByName("Body").Addr().Interface()
		}
		args := req.Params.Arguments
		if len(args) > maxBody {
			return toolError(huma.Error413RequestEntityTooLarge("request body exceeds maximum allowed size")), nil
		}
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		var raw any
		if err := json.Unmarshal(args, &raw); err != nil {
			return toolError(huma.Error400BadRequest("the arguments are not valid JSON")), nil
		}
		res := &huma.ValidateResult{}
		huma.Validate(reg, rules, huma.NewPathBuffer(make([]byte, 0, 128), 0), huma.ModeWriteToServer, raw, res)
		if len(res.Errors) > 0 {
			se := huma.Error422UnprocessableEntity("validation failed", res.Errors...)
			var m *huma.ErrorModel
			if errors.As(se, &m) {
				for _, d := range m.Errors {
					if d != nil && d.Message == "unexpected property" {
						d.Location = ""
					}
				}
			}
			return toolError(se), nil
		}
		if err := json.Unmarshal(args, target); err != nil {
			return toolError(huma.Error400BadRequest("the arguments do not fit the tool's input")), nil
		}
		out, err := run(ctx, in)
		if err != nil {
			return toolError(s.httpError(err)), nil
		}
		b := reflect.ValueOf(out).Elem().FieldByName("Body").Interface()
		j, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(j)}},
			StructuredContent: json.RawMessage(j),
		}, nil
	})
}

func toolError(err error) *mcp.CallToolResult {
	text := err.Error()
	var m *huma.ErrorModel
	if errors.As(err, &m) {
		if b, e := json.Marshal(m); e == nil {
			text = string(b)
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func (s *service) httpError(err error) error {
	if err == nil {
		return nil
	}
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return huma.Error400BadRequest("request canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return huma.Error408RequestTimeout("request timed out")
	}
	if errors.Is(err, saft.ErrTooLarge) {
		return huma.Error413RequestEntityTooLarge("SAF-T XML exceeds maximum allowed size")
	}
	var problems saft.Problems
	if errors.As(err, &problems) {
		details := make([]error, len(problems))
		for i, p := range problems {
			details[i] = &huma.ErrorDetail{Location: p.Field, Message: p.Message}
		}
		return huma.Error422UnprocessableEntity("SAF-T (PT) 1.04_01 validation failed", details...)
	}
	if errors.Is(err, saft.ErrMalformedXML) {
		if strings.Contains(err.Error(), "unsupported XML character encoding") {
			return huma.Error400BadRequest("unsupported XML character encoding")
		}
		return huma.Error400BadRequest("invalid SAF-T XML: malformed syntax or structure")
	}
	// Never echo arbitrary raw error strings that could include XML input or sensitive fields.
	return huma.Error400BadRequest("invalid SAF-T input")
}

// stripReadOnlyProps removes read-only top-level "$schema" from MCP input schemas.
func stripReadOnlyProps(schema map[string]any) {
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return
	}
	delete(props, "$schema")
}

func inlineSchema(reg huma.Registry, t reflect.Type, hint string) map[string]any {
	var m map[string]any
	b, _ := json.Marshal(reg.Schema(t, false, hint))
	_ = json.Unmarshal(b, &m)
	defs := reg.Map()
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				if d, ok := defs[strings.TrimPrefix(ref, "#/components/schemas/")]; ok {
					var dm map[string]any
					b, _ := json.Marshal(d)
					_ = json.Unmarshal(b, &dm)
					return walk(dm)
				}
			}
			for k, e := range x {
				x[k] = walk(e)
			}
			return x
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
			return x
		}
		return v
	}
	walk(m)
	return m
}
