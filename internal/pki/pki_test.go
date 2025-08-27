
package pki

import (
	cr "securemsg/internal/crypto"
	"crypto/x509"
	"testing"
)

func TestCAAndIssue(t *testing.T) {
	ca, err := MakeCA()
	if err != nil { t.Fatal(err) }
	if ca.Cert.NotAfter.Sub(ca.Cert.NotBefore).Hours() < (20*365-1)*24 {
		t.Fatal("CA validity less than 20y")
	}
	// Build CSR + issue
	priv, pub, err := cr.GenerateStaticP384()
	if err != nil { t.Fatal(err) }
	_ = pub
	csrDER, _, err := BuildCSR(priv, PartySpec{
		CommonName: "Paribu", Domain: "paribu.com", Org: "Paribu", OrgUnit: "Security", Country: "TR",
	})
	if err != nil { t.Fatal(err) }
	csr, err := VerifyCSR(csrDER)
	if err != nil { t.Fatal(err) }
	der, pem, err := IssueLeaf(ca, csr)
	if err != nil { t.Fatal(err) }
	_ = pem
	leaf, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	if leaf.NotAfter.Sub(leaf.NotBefore).Hours() < (10*365-1)*24 {
		t.Fatal("Leaf validity less than 10y")
	}
	if leaf.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		t.Fatal("missing KeyAgreement")
	}
	// chain verify
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatal("verify failed:", err)
	}
}
