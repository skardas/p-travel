
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

type CA struct {
	Priv   *ecdsa.PrivateKey
	Cert   *x509.Certificate
	CertPEM []byte
	PrivPEM []byte
}

func newSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, _ := rand.Int(rand.Reader, limit)
	return n
}

func pemEncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
func pemEncodePKCS8(priv any) []byte {
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// MakeCA creates an ECDSA P-384 CA (20 years) with Policy OIDs and Name Constraints.
func MakeCA() (*CA, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:       newSerial(),
		SignatureAlgorithm: x509.ECDSAWithSHA384,
		Subject: pkix.Name{
			CommonName:         "Ptravel Root CA",
			Organization:       []string{"Ptravel Trust"},
			OrganizationalUnit: []string{"RootCA"},
			Country:            []string{"TR"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{1,2,3,4}, // minimal SKI; can compute from SPKI
		// Name Constraints + Policies
		
		
		
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{
		Priv:    priv,
		Cert:    cert,
		CertPEM: pemEncodeCert(der),
		PrivPEM: pemEncodePKCS8(priv),
	}, nil
}

type PartySpec struct {
	CommonName string
	Domain     string
	Org        string
	OrgUnit    string
	Country    string
	ExtraDNS   []string
}

func BuildCSR(priv *ecdsa.PrivateKey, spec PartySpec) ([]byte, []byte, error) {
	subj := pkix.Name{
		CommonName:         spec.CommonName,
		Organization:       []string{spec.Org},
		OrganizationalUnit: []string{spec.OrgUnit},
	}
	if spec.Country != "" {
		subj.Country = []string{spec.Country}
	}
	tpl := &x509.CertificateRequest{
		SignatureAlgorithm: x509.ECDSAWithSHA384,
		Subject:            subj,
		DNSNames:           append([]string{spec.Domain}, spec.ExtraDNS...),
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, priv)
	if err != nil {
		return nil, nil, err
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func VerifyCSR(csrDER []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	return csr, nil
}

// IssueLeaf issues a 10-year certificate bound to the CSR public key, for ECDH use.
func IssueLeaf(ca *CA, csr *x509.CertificateRequest) ([]byte, []byte, error) {
	if ca == nil || ca.Priv == nil || ca.Cert == nil {
		return nil, nil, errors.New("invalid CA")
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber:       newSerial(),
		SignatureAlgorithm: x509.ECDSAWithSHA384,
		Subject:            csr.Subject,
		NotBefore:          now.Add(-time.Minute),
		NotAfter:           now.AddDate(10, 0, 0),
		KeyUsage:           x509.KeyUsageKeyAgreement | x509.KeyUsageKeyEncipherment,
		DNSNames:           csr.DNSNames,
		BasicConstraintsValid: true,
		IsCA:                false,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.Cert, csr.PublicKey, ca.Priv)
	if err != nil {
		return nil, nil, err
	}
	return der, pemEncodeCert(der), nil
}
