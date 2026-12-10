package saft

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Portaria n.º 363/2010 and Despacho n.º 8632/2014 RSA-SHA1 document signing and hash-chain verification.
//
// Each consecutive document inside a series signs the canonical string:
//
//	<DocDate>;<SystemEntryDate>;<DocNo>;<GrossTotal>;<PreviousHash>
//
// where PreviousHash is "" for the first document in the series (or the last hash of the preceding
// fiscal year for multiannual series per Despacho n.º 8632/2014 §2.1.5), and GrossTotal is formatted
// with two decimal places (e.g. "123.00") per Despacho n.º 8632/2014 §4.5.
//
// Note: Portaria n.º 363/2010 mandates 1024-bit RSA keys so the base64 signature fits the SAF-T XSD
// Hash maxLength of 172 characters (2048-bit RSA produces 344 base64 characters).

// HashPayload builds the canonical Portaria n.º 363/2010 signing string, normalizing GrossTotal
// to two decimal places when valid.
func HashPayload(docDate, systemEntryDate, docNo, grossTotal, previousHash string) string {
	return docDate + ";" + systemEntryDate + ";" + docNo + ";" + normalizeGross2(grossTotal) + ";" + previousHash
}

func normalizeGross2(s string) string {
	if r := parseRat(s); r != nil {
		// Only normalize exact 2-decimal amounts ("123", "123.0", "123.000" -> "123.00").
		// Amounts with sub-cent digits ("123.004") are NOT rounded so they cannot forge a "123.00" signature.
		scaled := new(big.Rat).Mul(r, big.NewRat(100, 1))
		if scaled.IsInt() {
			return r.FloatString(2)
		}
		return strings.TrimSpace(s)
	}
	return s
}

// SignHash computes the base64-encoded RSA-PKCS1v15-SHA1 signature required by Portaria n.º 363/2010.
// Per Portaria n.º 363/2010 Annex I and saftpt1.04_01.xsd (SAFPTHash maxLength=172), priv must be a 1024-bit RSA key.
func SignHash(docDate, systemEntryDate, docNo, grossTotal, previousHash string, priv *rsa.PrivateKey) (string, error) {
	if priv == nil {
		return "", errors.New("saft: RSA private key is required")
	}
	if priv.N == nil || priv.N.BitLen() != 1024 {
		return "", errors.New("saft: Portaria 363/2010 requires a 1024-bit RSA private key (XSD Hash maxLength is 172)")
	}
	payload := HashPayload(docDate, systemEntryDate, docNo, grossTotal, previousHash)
	sum := sha1.Sum([]byte(payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA1, sum[:])
	if err != nil {
		return "", fmt.Errorf("saft: sign document hash: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyDocumentHash verifies a single base64 RSA-SHA1 document signature.
func VerifyDocumentHash(docDate, systemEntryDate, docNo, grossTotal, previousHash, sigBase64 string, pub *rsa.PublicKey) error {
	if pub == nil {
		return errors.New("saft: RSA public key is required")
	}
	sig, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return fmt.Errorf("decode base64 hash: %w", err)
	}
	payload := HashPayload(docDate, systemEntryDate, docNo, grossTotal, previousHash)
	sum := sha1.Sum([]byte(payload))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA1, sum[:], sig)
}

// HashCharacters extracts the 4 statutory printed/QR characters (positions 1, 11, 21, 31 —
// 0-indexed 0, 10, 20, 30) from a document Hash, or returns "0" for uncertified documents.
func HashCharacters(hash string) string {
	if hash == "" || hash == "0" {
		return "0"
	}
	if len(hash) < 31 {
		return ""
	}
	return string([]byte{hash[0], hash[10], hash[20], hash[30]})
}

// ParseRSAPublicKey parses a PEM- or DER-encoded RSA public key (certificate, PKIX, or PKCS#1).
func ParseRSAPublicKey(data []byte) (*rsa.PublicKey, error) {
	if len(data) == 0 {
		return nil, errors.New("saft: empty public key")
	}
	parseDER := func(der []byte) (*rsa.PublicKey, bool) {
		if cert, err := x509.ParseCertificate(der); err == nil {
			if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				return pub, true
			}
			return nil, false
		}
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			if rsaPub, ok := pub.(*rsa.PublicKey); ok {
				return rsaPub, true
			}
			return nil, false
		}
		if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
			return pub, true
		}
		return nil, false
	}
	var sawPEM bool
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if pub, ok := parseDER(block.Bytes); ok {
			return pub, nil
		}
	}
	if !sawPEM {
		if pub, ok := parseDER(data); ok {
			return pub, nil
		}
	}
	return nil, errors.New("saft: unable to parse RSA public key")
}

// MaxAdditionalKeys bounds the number of originating-software RSA public keys accepted
// for integrated (SourceBilling="I") verification to prevent CPU amplification DoS.
const MaxAdditionalKeys = 32

// VerifyHashesOptions configures chain verification across partial/monthly, multiannual, or integrated SAF-T files.
type VerifyHashesOptions struct {
	// InitialHashes supplies the starting previous Hash for a series (keyed by "<Type> <Series>",
	// e.g. "FT A2026") when verifying a monthly slice or a multiannual series chained from the
	// prior fiscal year (Despacho n.º 8632/2014 §2.1.5).
	InitialHashes map[string]string
	// AllowUncertified explicitly permits documents with Hash=="0" to be skipped before the first
	// signed document in a series. Off by default (strict): unsigned Header.SoftwareCertificateNumber==0
	// and SourceBilling=="M" never silently bypass verification. Empty Hash=="" is always rejected.
	AllowUncertified bool
	// AdditionalKeys supplies optional originating-software 1024-bit RSA public keys (up to MaxAdditionalKeys)
	// for integrated documents (SourceBilling == "I") that preserve the original vendor's signature
	// per Despacho n.º 8632/2014 §2.3.4.
	AdditionalKeys []*rsa.PublicKey
}

// HashCheckResult reports the result of verifying the Portaria n.º 363/2010 hash chain across an AuditFile.
type HashCheckResult struct {
	Checked  int       `json:"checked"`
	Skipped  int       `json:"skipped"`
	Valid    bool      `json:"valid"`
	Problems []Problem `json:"problems"`
}

// VerifyHashes verifies Portaria n.º 363/2010 RSA-SHA1 signature chains across SalesInvoices,
// MovementOfGoods and WorkingDocuments in strict mode (AllowUncertified is false).
func VerifyHashes(af *AuditFile, pub *rsa.PublicKey) HashCheckResult {
	return VerifyHashesContext(context.Background(), af, pub, VerifyHashesOptions{})
}

// VerifyHashesWithOptions verifies Portaria n.º 363/2010 RSA-SHA1 signature chains grouped by
// document series ("<Type> <Series>", split at the last '/') and ordered by numeric sequence number
// within each series.
func VerifyHashesWithOptions(af *AuditFile, pub *rsa.PublicKey, opts VerifyHashesOptions) HashCheckResult {
	return VerifyHashesContext(context.Background(), af, pub, opts)
}

// VerifyHashesContext is like VerifyHashesWithOptions while honoring ctx cancellation mid-verification.
func VerifyHashesContext(ctx context.Context, af *AuditFile, pub *rsa.PublicKey, opts VerifyHashesOptions) HashCheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	res := HashCheckResult{Problems: []Problem{}}
	if af == nil {
		res.Problems = append(res.Problems, Problem{Field: "AuditFile", Message: "audit file is nil"})
		return res
	}
	if af.truncated {
		res.Problems = append(res.Problems, Problem{Field: "AuditFile", Message: "SAF-T XML exceeded structural error limit and was not decoded; hashes not verified"})
		return res
	}
	if len(af.xmlProblems) > 0 {
		res.Problems = append(res.Problems, Problem{Field: "AuditFile", Message: "SAF-T XML has structural errors; hashes cannot be trusted"})
		return res
	}
	if pub == nil {
		res.Problems = append(res.Problems, Problem{Field: "PublicKey", Message: "RSA public key is required"})
		return res
	}
	if len(opts.AdditionalKeys) > MaxAdditionalKeys {
		res.Problems = append(res.Problems, Problem{Field: "AdditionalKeys", Message: fmt.Sprintf("too many additional RSA public keys (maximum %d)", MaxAdditionalKeys)})
		return res
	}
	// Validate and deduplicate AdditionalKeys (must be 1024-bit per Portaria 363/2010) to prevent CPU amplification.
	var addKeys []*rsa.PublicKey
	if len(opts.AdditionalKeys) > 0 {
		seen := map[string]bool{}
		if pub.N != nil {
			seen[fmt.Sprintf("%x:%d", pub.N, pub.E)] = true
		}
		for i, ak := range opts.AdditionalKeys {
			if ak == nil || ak.N == nil || ak.N.BitLen() != 1024 {
				res.Problems = append(res.Problems, Problem{Field: fmt.Sprintf("AdditionalKeys[%d]", i), Message: "additional RSA public key must be a 1024-bit RSA key"})
				return res
			}
			k := fmt.Sprintf("%x:%d", ak.N, ak.E)
			if seen[k] {
				continue
			}
			seen[k] = true
			addKeys = append(addKeys, ak)
		}
	}
	if af.SourceDocuments == nil {
		res.Problems = append(res.Problems, Problem{Field: "SourceDocuments", Message: "no SourceDocuments present; no document hashes verified"})
		return res
	}

	var ps Problems
	canceled := false
	verifyGroup := func(section string, docs []hashableDoc) {
		if canceled {
			return
		}
		bySeries := map[string][]hashableDoc{}
		var seriesOrder []string
		for _, d := range docs {
			if ctx.Err() != nil {
				canceled = true
				ps.add("AuditFile", "hash verification canceled")
				return
			}
			series, seq := splitDocSeries(d.docNo)
			d.seq = seq
			if _, exists := bySeries[series]; !exists {
				seriesOrder = append(seriesOrder, series)
			}
			bySeries[series] = append(bySeries[series], d)
		}
		for _, series := range seriesOrder {
			list := bySeries[series]
			slices.SortStableFunc(list, func(a, b hashableDoc) int {
				if a.seq != nil && b.seq != nil {
					return a.seq.Cmp(b.seq)
				}
				return strings.Compare(a.docNo, b.docNo)
			})
			prev := opts.InitialHashes[series]
			sawSigned := prev != ""
			for _, d := range list {
				if ctx.Err() != nil {
					canceled = true
					ps.add("AuditFile", "hash verification canceled")
					return
				}
				field := safeDocField(section, d.docNo, d.idx)
				if d.hash == "" {
					ps.add(field, "missing document hash")
					continue
				}
				if d.hash == "0" {
					// Only explicit caller opt-in (AllowUncertified) may skip Hash="0", and never
					// after a signed document or InitialHash in the same series.
					// Per Despacho 8632/2014 §2.4.2, SourceBilling="M" documents must also be signed.
					if opts.AllowUncertified && !sawSigned {
						res.Skipped++
						continue
					}
					ps.add(field, "uncertified hash '0' not permitted in certified series")
					continue
				}
				res.Checked++
				var err error
				// Fast-fail non-172-char hashes before any RSA work (Portaria 363/2010 1024-bit RSA = 128 bytes = 172 base64 chars).
				if len(d.hash) != 172 {
					err = errors.New("invalid hash length")
				} else {
					sig, decErr := base64.StdEncoding.DecodeString(d.hash)
					if decErr != nil || len(sig) != 128 {
						err = errors.New("invalid base64 hash")
					} else {
						sum := sha1.Sum([]byte(HashPayload(d.docDate, d.sysEntry, d.docNo, d.grossTotal, prev)))
						err = rsa.VerifyPKCS1v15(pub, crypto.SHA1, sum[:], sig)
						if err != nil && d.sourceBilling == "I" {
							for _, ak := range addKeys {
								if ctx.Err() != nil {
									canceled = true
									ps.add("AuditFile", "hash verification canceled")
									return
								}
								if rsa.VerifyPKCS1v15(ak, crypto.SHA1, sum[:], sig) == nil {
									err = nil
									break
								}
							}
						}
					}
				}
				if err != nil {
					if d.sourceBilling == "I" {
						ps.add(field, "integrated (SourceBilling='I') document signature not verified by provided key(s)")
					} else {
						ps.add(field, "hash signature verification failed")
					}
				}
				prev = d.hash
				sawSigned = true
			}
		}
	}

	if si := af.SourceDocuments.SalesInvoices; si != nil {
		docs := make([]hashableDoc, len(si.Invoices))
		for i, inv := range si.Invoices {
			docs[i] = hashableDoc{
				idx: i, docNo: inv.InvoiceNo, docDate: inv.InvoiceDate, sysEntry: inv.SystemEntryDate,
				grossTotal: inv.DocumentTotals.GrossTotal, hash: inv.Hash, sourceBilling: inv.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("SalesInvoices", docs)
	}
	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		docs := make([]hashableDoc, len(mg.StockMovements))
		for i, sm := range mg.StockMovements {
			docs[i] = hashableDoc{
				idx: i, docNo: sm.DocumentNumber, docDate: sm.MovementDate, sysEntry: sm.SystemEntryDate,
				grossTotal: sm.DocumentTotals.GrossTotal, hash: sm.Hash, sourceBilling: sm.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("MovementOfGoods", docs)
	}
	if wd := af.SourceDocuments.WorkingDocuments; wd != nil {
		docs := make([]hashableDoc, len(wd.WorkDocuments))
		for i, doc := range wd.WorkDocuments {
			docs[i] = hashableDoc{
				idx: i, docNo: doc.DocumentNumber, docDate: doc.WorkDate, sysEntry: doc.SystemEntryDate,
				grossTotal: doc.DocumentTotals.GrossTotal, hash: doc.Hash, sourceBilling: doc.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("WorkingDocuments", docs)
	}

	if !canceled && len(ps) == 0 && res.Checked == 0 && res.Skipped == 0 {
		ps.add("SourceDocuments", "no signable documents found to verify")
	}

	if len(ps) > 0 {
		res.Problems = ps
	}
	res.Valid = len(res.Problems) == 0 && !canceled
	return res
}

type hashableDoc struct {
	idx                                                       int
	docNo, docDate, sysEntry, grossTotal, hash, sourceBilling string
	seq                                                       *big.Int
}

// safeDocField builds a bounded Problem.Field path so oversized or control-char attacker
// document identifiers are never echoed into error responses.
func safeDocField(section, docNo string, idx int) string {
	if len(docNo) == 0 || len(docNo) > 60 {
		return fmt.Sprintf("%s[%d]", section, idx)
	}
	for i := 0; i < len(docNo); i++ {
		if docNo[i] < 0x20 || docNo[i] == 0x7f {
			return fmt.Sprintf("%s[%d]", section, idx)
		}
	}
	return section + "." + docNo
}

// splitDocSeries splits "<Type> <Series>/<Number>" on the LAST '/' (handling doc types containing '/').
// Sequence digit length is capped at 30 digits (XSD DocumentNumber maxLength is 60) to prevent quadratic big.Int CPU DoS.
func splitDocSeries(docNo string) (series string, seq *big.Int) {
	idx := strings.LastIndexByte(docNo, '/')
	if idx < 0 {
		return docNo, nil
	}
	seqStr := docNo[idx+1:]
	if len(seqStr) == 0 || len(seqStr) > 30 {
		return docNo[:idx], nil
	}
	for j := 0; j < len(seqStr); j++ {
		if seqStr[j] < '0' || seqStr[j] > '9' {
			return docNo[:idx], nil
		}
	}
	n, ok := new(big.Int).SetString(seqStr, 10)
	if !ok {
		return docNo[:idx], nil
	}
	return docNo[:idx], n
}
