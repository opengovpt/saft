// Package saft is a dependency-free Go toolkit for Portugal's SAF-T (PT) 1.04_01
// Standard Audit File for Tax Purposes (Portaria n.º 302/2016,
// namespace urn:OECD:StandardAuditFile-Tax:PT_1.04_01).
//
// It reads UTF-8 and Windows-1252 / ISO-8859-1 SAF-T XML files, validates every XSD rule
// (including XSD 1.1 assertions, unique keys and keyref referential integrity), verifies
// Portaria n.º 363/2010 RSA-SHA1 document signature chains, computes exact integer-cent
// fiscal and VAT summaries, and writes schema-valid SAF-T (PT) 1.04_01 XML.
package saft

import (
	"bytes"
	"encoding/xml"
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

// Problems is the list of every validation error returned by Check.
type Problems []Problem

func (ps Problems) Error() string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.Error()
	}
	return strings.Join(parts, "; ")
}

func (ps *Problems) add(field, msg string) {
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

// Read parses a SAF-T (PT) 1.04_01 XML document (UTF-8, Windows-1252 or ISO-8859-1)
// up to DefaultMaxReadBytes. Call af.Check() to validate the parsed AuditFile.
func Read(r io.Reader) (*AuditFile, error) {
	return ReadLimit(r, DefaultMaxReadBytes)
}

// ReadLimit parses a SAF-T (PT) 1.04_01 XML document capped at maxBytes.
func ReadLimit(r io.Reader, maxBytes int64) (*AuditFile, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReadBytes
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("saft: read XML: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("saft: XML exceeded limit of %d bytes", maxBytes)
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = charsetReader
	var af AuditFile
	if err := dec.Decode(&af); err != nil {
		return nil, fmt.Errorf("saft: decode XML: %w", err)
	}
	return &af, nil
}

// Write validates af via Check and writes an indented, schema-compliant SAF-T (PT) 1.04_01 XML document.
// If Header.AuditFileVersion or Header.CurrencyCode are empty, they default to "1.04_01" and "EUR".
func Write(w io.Writer, af *AuditFile) error {
	if af == nil {
		return Problems{{Field: "AuditFile", Message: "audit file is nil"}}
	}
	cp := *af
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

// charsetReader decodes Windows-1252 and ISO-8859-1 SAF-T exports into UTF-8 with zero external dependencies.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8":
		return input, nil
	case "windows-1252", "cp1252", "iso-8859-1", "iso8859-1", "latin1", "latin-1":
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
				b.WriteRune(win1252High[c-0x80])
			}
		}
		return strings.NewReader(b.String()), nil
	default:
		return nil, fmt.Errorf("unsupported XML charset %q", charset)
	}
}

// Windows-1252 mapping for bytes 0x80..0x9F.
var win1252High = [32]rune{
	0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
	0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
}
