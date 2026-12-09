package saft

import (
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
		return r.FloatString(2)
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

// VerifyHashesOptions configures chain verification across partial/monthly or multiannual SAF-T files.
type VerifyHashesOptions struct {
	// InitialHashes supplies the starting previous Hash for a series (keyed by "<Type> <Series>",
	// e.g. "FT A2026") when verifying a monthly slice or a multiannual series chained from the
	// prior fiscal year (Despacho n.º 8632/2014 §2.1.5).
	InitialHashes map[string]string
	// AllowUncertified permits documents with Hash=="0" to be skipped (e.g. SoftwareCertificateNumber==0
	// or recovered manual SourceBilling=="M"). Empty Hash=="" is always rejected.
	AllowUncertified bool
}

// HashCheckResult reports the result of verifying the Portaria n.º 363/2010 hash chain across an AuditFile.
type HashCheckResult struct {
	Checked  int       `json:"checked"`
	Skipped  int       `json:"skipped"`
	Valid    bool      `json:"valid"`
	Problems []Problem `json:"problems"`
}

// VerifyHashes verifies Portaria n.º 363/2010 RSA-SHA1 signature chains across SalesInvoices,
// MovementOfGoods and WorkingDocuments using strict defaults (AllowUncertified is enabled only
// when Header.SoftwareCertificateNumber == 0).
func VerifyHashes(af *AuditFile, pub *rsa.PublicKey) HashCheckResult {
	allowUncert := af != nil && af.Header.SoftwareCertificateNumber == 0
	return VerifyHashesWithOptions(af, pub, VerifyHashesOptions{AllowUncertified: allowUncert})
}

// VerifyHashesWithOptions verifies Portaria n.º 363/2010 RSA-SHA1 signature chains grouped by
// document series ("<Type> <Series>", split at the last '/') and ordered by numeric sequence number
// within each series.
func VerifyHashesWithOptions(af *AuditFile, pub *rsa.PublicKey, opts VerifyHashesOptions) HashCheckResult {
	res := HashCheckResult{Problems: []Problem{}}
	if af == nil || af.SourceDocuments == nil {
		res.Valid = true
		return res
	}
	if pub == nil {
		res.Problems = append(res.Problems, Problem{Field: "PublicKey", Message: "RSA public key is required"})
		return res
	}

	var ps Problems
	verifyGroup := func(section string, docs []hashableDoc) {
		bySeries := map[string][]hashableDoc{}
		var seriesOrder []string
		for _, d := range docs {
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
				if d.hash == "" {
					ps.add(section+"."+d.docNo, "missing document hash")
					continue
				}
				if d.hash == "0" {
					// Manual/recovered ("M") documents or uncertified software may carry "0" if not breaking a certified chain.
					if (opts.AllowUncertified || d.sourceBilling == "M") && !sawSigned {
						res.Skipped++
						continue
					}
					ps.add(section+"."+d.docNo, "uncertified hash '0' not permitted in certified series")
					continue
				}
				res.Checked++
				if err := VerifyDocumentHash(d.docDate, d.sysEntry, d.docNo, d.grossTotal, prev, d.hash, pub); err != nil {
					ps.add(section+"."+d.docNo, "hash signature verification failed")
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
				docNo: inv.InvoiceNo, docDate: inv.InvoiceDate, sysEntry: inv.SystemEntryDate,
				grossTotal: inv.DocumentTotals.GrossTotal, hash: inv.Hash, sourceBilling: inv.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("SalesInvoices", docs)
	}
	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		docs := make([]hashableDoc, len(mg.StockMovements))
		for i, sm := range mg.StockMovements {
			docs[i] = hashableDoc{
				docNo: sm.DocumentNumber, docDate: sm.MovementDate, sysEntry: sm.SystemEntryDate,
				grossTotal: sm.DocumentTotals.GrossTotal, hash: sm.Hash, sourceBilling: sm.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("MovementOfGoods", docs)
	}
	if wd := af.SourceDocuments.WorkingDocuments; wd != nil {
		docs := make([]hashableDoc, len(wd.WorkDocuments))
		for i, doc := range wd.WorkDocuments {
			docs[i] = hashableDoc{
				docNo: doc.DocumentNumber, docDate: doc.WorkDate, sysEntry: doc.SystemEntryDate,
				grossTotal: doc.DocumentTotals.GrossTotal, hash: doc.Hash, sourceBilling: doc.DocumentStatus.SourceBilling,
			}
		}
		verifyGroup("WorkingDocuments", docs)
	}

	if len(ps) > 0 {
		res.Problems = ps
	}
	res.Valid = len(res.Problems) == 0
	return res
}

type hashableDoc struct {
	docNo, docDate, sysEntry, grossTotal, hash, sourceBilling string
	seq                                                       *big.Int
}

// splitDocSeries splits "<Type> <Series>/<Number>" on the LAST '/' (handling doc types containing '/').
func splitDocSeries(docNo string) (series string, seq *big.Int) {
	idx := strings.LastIndexByte(docNo, '/')
	if idx < 0 {
		return docNo, nil
	}
	n, ok := new(big.Int).SetString(docNo[idx+1:], 10)
	if !ok {
		return docNo[:idx], nil
	}
	return docNo[:idx], n
}
