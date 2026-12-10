// Package saft is a dependency-free Go toolkit for Portugal's SAF-T (PT) 1.04_01
// Standard Audit File for Tax Purposes (Portaria n.º 302/2016,
// namespace urn:OECD:StandardAuditFile-Tax:PT_1.04_01).
//
// It reads UTF-8, Windows-1252, ISO-8859-1 and ISO-8859-15 SAF-T XML files, validates every XSD
// rule (including XML structure, XSD 1.1 assertions, unique keys and keyref referential integrity),
// verifies Portaria n.º 363/2010 RSA-SHA1 document signature chains, computes exact
// rational-arithmetic fiscal and VAT summaries, and writes schema-valid SAF-T (PT) 1.04_01 XML.
package saft

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// Namespace is the target namespace of AT's official saftpt1.04_01.xsd.
	Namespace = "urn:OECD:StandardAuditFile-Tax:PT_1.04_01"
	// Version is the statutory AuditFileVersion for SAF-T (PT) 1.04_01.
	Version = "1.04_01"
	// CurrencyEUR is the only currency permitted in AuditFile.Header.CurrencyCode.
	CurrencyEUR = "EUR"
	// ConsumidorFinal is the statutory Portuguese NIF for unidentified final consumers.
	ConsumidorFinal = "999999990"
	// Unknown is the statutory Portuguese sentinel ("Desconhecido") allowed in AccountID and CustomerCountry.
	Unknown = "Desconhecido"

	// DefaultMaxReadBytes caps Read at 64 MiB. Use ReadLimit for larger annual files.
	DefaultMaxReadBytes int64 = 64 << 20
)

var (
	// ErrTooLarge is returned by Read / ReadLimit when the input exceeds the configured byte limit.
	ErrTooLarge = errors.New("saft: XML exceeded size limit")
	// ErrMalformedXML is returned by Read / ReadLimit when the input is not well-formed XML or cannot be decoded.
	ErrMalformedXML = errors.New("saft: malformed XML")
)

// Problem names one validation error found on a SAF-T file.
type Problem struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p Problem) Error() string {
	if p.Field == "" {
		return p.Message
	}
	return p.Field + ": " + p.Message
}

// Problems is the list of every validation error returned by Check (capped at MaxProblems).
type Problems []Problem

func (ps Problems) Error() string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.Error()
	}
	return strings.Join(parts, "; ")
}

func (ps *Problems) add(field, msg string) {
	if len(*ps) > MaxProblems {
		return
	}
	if len(*ps) == MaxProblems {
		*ps = append(*ps, Problem{Message: fmt.Sprintf("additional problems omitted (limit %d)", MaxProblems)})
		return
	}
	*ps = append(*ps, Problem{Field: field, Message: msg})
}

func (ps Problems) err() error {
	if len(ps) == 0 {
		return nil
	}
	return ps
}

// Code is an entry in an official SAF-T (PT) code table.
type Code struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// Find looks up code in list.
func Find(list []Code, code string) (Code, bool) {
	for _, c := range list {
		if c.Code == code {
			return c, true
		}
	}
	return Code{}, false
}

// Read parses a SAF-T (PT) 1.04_01 XML document (UTF-8, Windows-1252, ISO-8859-1 or ISO-8859-15)
// up to DefaultMaxReadBytes. Call af.Check() to validate both XML structure and field/business rules.
func Read(r io.Reader) (*AuditFile, error) {
	return ReadLimit(r, DefaultMaxReadBytes)
}

// ReadLimit parses a SAF-T (PT) 1.04_01 XML document capped at maxBytes.
func ReadLimit(r io.Reader, maxBytes int64) (*AuditFile, error) {
	return ReadLimitContext(context.Background(), r, maxBytes)
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// ReadLimitContext parses a SAF-T (PT) 1.04_01 XML document capped at maxBytes while honoring ctx cancellation.
func ReadLimitContext(ctx context.Context, r io.Reader, maxBytes int64) (*AuditFile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReadBytes
	}
	raw, err := io.ReadAll(io.LimitReader(ctxReader{ctx: ctx, r: r}, maxBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("saft: read XML: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, maxBytes)
	}

	// Pass 1: streaming structural check (O(depth) memory) catches wrong namespace, attributes,
	// unknown/out-of-order elements, missing required zero-value elements, empty leaves,
	// element-only text, DOCTYPE, and trailing junk while honoring ctx cancellation.
	xmlProbs, err := validateXMLStructureContext(ctx, raw)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", ErrMalformedXML, err)
	}
	// If the document is already saturated with structural errors (>MaxProblems), avoid
	// allocating millions of broken Go structs during xml.Decode (OOM protection), and mark
	// truncated so VerifyHashes and Summarize fail closed.
	if len(xmlProbs) > MaxProblems {
		return &AuditFile{xmlProblems: xmlProbs, truncated: true}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dec := xml.NewDecoder(ctxReader{ctx: ctx, r: bytes.NewReader(raw)})
	dec.CharsetReader = charsetReader
	var af AuditFile
	if err := dec.Decode(&af); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Sanitize decode error so sensitive XML values are not echoed back.
		return nil, fmt.Errorf("%w: invalid element value or structure", ErrMalformedXML)
	}
	af.xmlProblems = xmlProbs
	return &af, nil
}

// Write validates af via Check and writes an indented, schema-compliant SAF-T (PT) 1.04_01 XML document.
// If Header.AuditFileVersion or Header.CurrencyCode are empty, they default to "1.04_01" and "EUR".
func Write(w io.Writer, af *AuditFile) error {
	if af == nil {
		return Problems{{Field: "AuditFile", Message: "audit file is nil"}}
	}
	cp := *af
	cp.xmlProblems = nil
	if cp.Header.AuditFileVersion == "" {
		cp.Header.AuditFileVersion = Version
	}
	if cp.Header.CurrencyCode == "" {
		cp.Header.CurrencyCode = CurrencyEUR
	}
	if err := cp.Check(); err != nil {
		return err
	}
	cp.XMLName = xml.Name{Space: Namespace, Local: "AuditFile"}
	cp.Xmlns = Namespace

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(&cp); err != nil {
		return fmt.Errorf("saft: encode XML: %w", err)
	}
	if err := enc.Flush(); err != nil {
		return fmt.Errorf("saft: flush XML: %w", err)
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

// charsetReader decodes UTF-8, Windows-1252, ISO-8859-1 and ISO-8859-15 into UTF-8 with zero external dependencies.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8":
		return input, nil
	case "windows-1252", "cp1252":
		raw, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		b.Grow(len(raw) * 2)
		for _, c := range raw {
			if c < 0x80 {
				b.WriteByte(c)
			} else if c >= 0xA0 {
				b.WriteRune(rune(c))
			} else {
				r := win1252High[c-0x80]
				if r == 0 {
					return nil, fmt.Errorf("invalid Windows-1252 byte 0x%02X", c)
				}
				b.WriteRune(r)
			}
		}
		return strings.NewReader(b.String()), nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1":
		raw, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		b.Grow(len(raw) * 2)
		for _, c := range raw {
			b.WriteRune(rune(c))
		}
		return strings.NewReader(b.String()), nil
	case "iso-8859-15", "iso8859-15", "latin9", "latin-9":
		raw, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		b.Grow(len(raw) * 2)
		for _, c := range raw {
			if r, ok := iso885915Diff[c]; ok {
				b.WriteRune(r)
			} else {
				b.WriteRune(rune(c))
			}
		}
		return strings.NewReader(b.String()), nil
	default:
		return nil, fmt.Errorf("unsupported XML charset %q", charset)
	}
}

// Windows-1252 mapping for bytes 0x80..0x9F (0 marks undefined bytes 0x81, 0x8D, 0x8F, 0x90, 0x9D).
var win1252High = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

var iso885915Diff = map[byte]rune{
	0xA4: 0x20AC, // €
	0xA6: 0x0160, // Š
	0xA8: 0x0161, // š
	0xB4: 0x017D, // Ž
	0xB8: 0x017E, // ž
	0xBC: 0x0152, // Œ
	0xBD: 0x0153, // œ
	0xBE: 0x0178, // Ÿ
}
