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
	"strings"
)

// Portaria n.º 363/2010 RSA-SHA1 document signing and hash-chain verification.
//
// Each consecutive document inside a series signs the canonical string:
//
//	<DocDate>;<SystemEntryDate>;<DocNo>;<GrossTotal>;<PreviousHash>
//
// where PreviousHash is "" for the first document in the series, and GrossTotal is formatted
// with two decimal places (e.g. "123.00").

// HashPayload builds the canonical Portaria n.º 363/2010 signing string.
func HashPayload(docDate, systemEntryDate, docNo, grossTotal, previousHash string) string {
	return docDate + ";" + systemEntryDate + ";" + docNo + ";" + grossTotal + ";" + previousHash
}

// SignHash computes the base64-encoded RSA-PKCS1v15-SHA1 signature required by Portaria n.º 363/2010.
func SignHash(docDate, systemEntryDate, docNo, grossTotal, previousHash string, priv *rsa.PrivateKey) (string, error) {
	if priv == nil {
		return "", errors.New("saft: RSA private key is required")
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
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			return pub, nil
		}
		return nil, errors.New("saft: certificate public key is not RSA")
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rsaPub, ok := pub.(*rsa.PublicKey); ok {
			return rsaPub, nil
		}
		return nil, errors.New("saft: public key is not RSA")
	}
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return pub, nil
	}
	return nil, errors.New("saft: unable to parse RSA public key")
}

// HashCheckResult reports the result of verifying the Portaria n.º 363/2010 hash chain across an AuditFile.
type HashCheckResult struct {
	Checked  int       `json:"checked"`
	Skipped  int       `json:"skipped"`
	Valid    bool      `json:"valid"`
	Problems []Problem `json:"problems"`
}

// VerifyHashes verifies Portaria n.º 363/2010 RSA-SHA1 signature chains across SalesInvoices,
// MovementOfGoods and WorkingDocuments (grouped by document series "<Type> <Series>").
// Documents with Hash == "0" (uncertified / recovered) are counted in Skipped.
func VerifyHashes(af *AuditFile, pub *rsa.PublicKey) HashCheckResult {
	res := HashCheckResult{Problems: []Problem{}}
	if af == nil || af.SourceDocuments == nil {
		res.Valid = true
		return res
	}
	if pub == nil {
		res.Problems = append(res.Problems, Problem{Field: "PublicKey", Message: "RSA public key is required"})
		return res
	}

	verifyGroup := func(section string, docs []hashableDoc) {
		prevBySeries := map[string]string{}
		for _, d := range docs {
			if d.hash == "" || d.hash == "0" {
				res.Skipped++
				continue
			}
			series := seriesPrefix(d.docNo)
			prev := prevBySeries[series]
			res.Checked++
			if err := VerifyDocumentHash(d.docDate, d.sysEntry, d.docNo, d.grossTotal, prev, d.hash, pub); err != nil {
				res.Problems = append(res.Problems, Problem{
					Field:   section + "." + d.docNo,
					Message: "hash signature verification failed",
				})
			}
			prevBySeries[series] = d.hash
		}
	}

	if si := af.SourceDocuments.SalesInvoices; si != nil {
		docs := make([]hashableDoc, len(si.Invoices))
		for i, inv := range si.Invoices {
			docs[i] = hashableDoc{inv.InvoiceNo, inv.InvoiceDate, inv.SystemEntryDate, inv.DocumentTotals.GrossTotal, inv.Hash}
		}
		verifyGroup("SalesInvoices", docs)
	}
	if mg := af.SourceDocuments.MovementOfGoods; mg != nil {
		docs := make([]hashableDoc, len(mg.StockMovements))
		for i, sm := range mg.StockMovements {
			docs[i] = hashableDoc{sm.DocumentNumber, sm.MovementDate, sm.SystemEntryDate, sm.DocumentTotals.GrossTotal, sm.Hash}
		}
		verifyGroup("MovementOfGoods", docs)
	}
	if wd := af.SourceDocuments.WorkingDocuments; wd != nil {
		docs := make([]hashableDoc, len(wd.WorkDocuments))
		for i, doc := range wd.WorkDocuments {
			docs[i] = hashableDoc{doc.DocumentNumber, doc.WorkDate, doc.SystemEntryDate, doc.DocumentTotals.GrossTotal, doc.Hash}
		}
		verifyGroup("WorkingDocuments", docs)
	}

	res.Valid = len(res.Problems) == 0
	return res
}

type hashableDoc struct {
	docNo, docDate, sysEntry, grossTotal, hash string
}

func seriesPrefix(docNo string) string {
	prefix, _, ok := strings.Cut(docNo, "/")
	if !ok {
		return docNo
	}
	return prefix
}
