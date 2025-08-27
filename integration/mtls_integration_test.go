package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	cr "securemsg/internal/crypto"
	"securemsg/internal/identity"
	"securemsg/internal/pki"
	"securemsg/internal/server"
	"strings"
	"testing"
	"time"
)

const (
	cReset   = "\x1b[0m"
	cBold    = "\x1b[1m"
	cBlue    = "\x1b[34m"
	cGreen   = "\x1b[32m"
	cMagenta = "\x1b[35m"
	cYellow  = "\x1b[33m"
)

// --- Pretty certificate utilities ---
func keyUsageStrings(ku x509.KeyUsage) []string {
	var out []string
	if ku&x509.KeyUsageDigitalSignature != 0 {
		out = append(out, "DigitalSignature")
	}
	if ku&x509.KeyUsageContentCommitment != 0 {
		out = append(out, "ContentCommitment")
	}
	if ku&x509.KeyUsageKeyEncipherment != 0 {
		out = append(out, "KeyEncipherment")
	}
	if ku&x509.KeyUsageDataEncipherment != 0 {
		out = append(out, "DataEncipherment")
	}
	if ku&x509.KeyUsageKeyAgreement != 0 {
		out = append(out, "KeyAgreement")
	}
	if ku&x509.KeyUsageCertSign != 0 {
		out = append(out, "CertSign")
	}
	if ku&x509.KeyUsageCRLSign != 0 {
		out = append(out, "CRLSign")
	}
	if ku&x509.KeyUsageEncipherOnly != 0 {
		out = append(out, "EncipherOnly")
	}
	if ku&x509.KeyUsageDecipherOnly != 0 {
		out = append(out, "DecipherOnly")
	}
	return out
}

func extKeyUsageStrings(kus []x509.ExtKeyUsage) []string {
	var out []string
	for _, k := range kus {
		switch k {
		case x509.ExtKeyUsageServerAuth:
			out = append(out, "ServerAuth")
		case x509.ExtKeyUsageClientAuth:
			out = append(out, "ClientAuth")
		case x509.ExtKeyUsageCodeSigning:
			out = append(out, "CodeSigning")
		case x509.ExtKeyUsageEmailProtection:
			out = append(out, "EmailProtection")
		case x509.ExtKeyUsageTimeStamping:
			out = append(out, "TimeStamping")
		case x509.ExtKeyUsageOCSPSigning:
			out = append(out, "OCSPSigning")
		default:
			out = append(out, fmt.Sprintf("Unknown(%d)", int(k)))
		}
	}
	return out
}

func certSummary(cert *x509.Certificate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%sSubject%s: %s\n", cYellow, cReset, cert.Subject.String())
	fmt.Fprintf(&b, "%sIssuer%s:  %s\n", cYellow, cReset, cert.Issuer.String())
	fmt.Fprintf(&b, "%sSerial%s:  0x%s\n", cYellow, cReset, cert.SerialNumber.Text(16))
	fmt.Fprintf(&b, "%sValidity%s:\n  NotBefore: %s\n  NotAfter:  %s\n", cYellow, cReset, cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	fmt.Fprintf(&b, "%sIsCA%s:     %t\n", cYellow, cReset, cert.IsCA)
	ku := strings.Join(keyUsageStrings(cert.KeyUsage), " | ")
	if ku == "" {
		ku = "(none)"
	}
	eku := strings.Join(extKeyUsageStrings(cert.ExtKeyUsage), ", ")
	if eku == "" {
		eku = "(none)"
	}
	fmt.Fprintf(&b, "%sKeyUsage%s: %s\n", cYellow, cReset, ku)
	fmt.Fprintf(&b, "%sExtKU%s:    %s\n", cYellow, cReset, eku)
	if len(cert.DNSNames) > 0 {
		fmt.Fprintf(&b, "%sSANs%s:    DNS=%v\n", cYellow, cReset, cert.DNSNames)
	}
	if len(cert.IPAddresses) > 0 {
		var ips []string
		for _, ip := range cert.IPAddresses {
			ips = append(ips, ip.String())
		}
		fmt.Fprintf(&b, "%sSANs%s:    IP=%v\n", cYellow, cReset, ips)
	}
	return b.String()
}

func parseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func tlsLeafCert(tc tls.Certificate) (*x509.Certificate, error) {
	if len(tc.Certificate) == 0 {
		return nil, fmt.Errorf("no leaf in tls cert")
	}
	return x509.ParseCertificate(tc.Certificate[0])
}

// buildTLSRoot creates a single test TLS root CA used by both parties.
func buildTLSRoot(t *testing.T) (*x509.CertPool, *ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rootTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TLS Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	return pool, rootKey, rootCert
}

// buildLeafFromRoot creates a leaf cert (usable for server & client auth) signed by the given root.
func buildLeafFromRoot(t *testing.T, rootKey *ecdsa.PrivateKey, rootCert *x509.Certificate, cn string) tls.Certificate {
	t.Helper()
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, rootCert, &leafKey.PublicKey, rootKey)

	return tls.Certificate{
		Certificate: [][]byte{leafDER, rootCert.Raw},
		PrivateKey:  leafKey,
	}
}

func setServerTLS(ts *httptest.Server, cert tls.Certificate, roots *x509.CertPool) {
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
}

func TestEndToEndIdentityAndMessaging(t *testing.T) {
	step := func(n int, title string) {
		t.Logf("\n%s%s====================[ STEP %d ] %s ====================%s\n", cBold, cBlue, n, title, cReset)
	}

	step(1, "Create Encryption CA (P-384, 20y)")
	// Encryption CA
	ca, err := pki.MakeCA()
	if err != nil {
		t.Fatal(err)
	}

	// Generate static P-384 keys for both parties and print public keys in hex (SEC1 uncompressed)
	aPriv, aPub, _ := cr.GenerateStaticP384()
	bPriv, bPub, _ := cr.GenerateStaticP384()
	aSEC1 := elliptic.MarshalCompressed(elliptic.P384(), aPub.X, aPub.Y)
	bSEC1 := elliptic.MarshalCompressed(elliptic.P384(), bPub.X, bPub.Y)
	t.Logf("\n%s%sSTEP 1 | Party A enc pub (SEC1 hex)%s\n  %s\n", cBold, cYellow, cReset, hex.EncodeToString(aSEC1))
	t.Logf("\n%s%sSTEP 1 | Party B enc pub (SEC1 hex)%s\n  %s\n", cBold, cYellow, cReset, hex.EncodeToString(bSEC1))

	// Pretty-print Encryption CA certificate
	if ca != nil && ca.Cert != nil {
		t.Logf("\n%s%sEncryption CA certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(ca.Cert))
	}

	step(2, "Provision Party A (Paribu): static P-384, CSR, issue leaf")
	// Party A (Paribu)
	aCSRDER, _, _ := pki.BuildCSR(aPriv, pki.PartySpec{CommonName: "Paribu", Domain: "paribu.com", Org: "Paribu", OrgUnit: "Security", Country: "TR"})
	aCSR, _ := pki.VerifyCSR(aCSRDER)
	_, aCertPEM, _ := pki.IssueLeaf(ca, aCSR)
	if aCertPEM != nil {
		if cert, err := parseCertPEM(aCertPEM); err == nil {
			t.Logf("\n%s%sParty A enc identity certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(cert))
		}
	}
	aPubDER, _ := x509.MarshalPKIXPublicKey(aPub)
	aPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: aPubDER})
	aCfg := server.NewPartyConfig("paribu.com", "Paribu", "Security", aPriv, aPub, string(aCertPEM), string(aPubPEM))
	aSrv := server.NewServer(aCfg)

	step(3, "Provision Party B (Binance): static P-384, CSR, issue leaf")
	// Party B (Binance)
	bCSRDER, _, _ := pki.BuildCSR(bPriv, pki.PartySpec{CommonName: "Binance", Domain: "binance.com", Org: "Binance", OrgUnit: "Security", Country: "MT"})
	bCSR, _ := pki.VerifyCSR(bCSRDER)
	_, bCertPEM, _ := pki.IssueLeaf(ca, bCSR)
	if bCertPEM != nil {
		if cert, err := parseCertPEM(bCertPEM); err == nil {
			t.Logf("\n%s%sParty B enc identity certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(cert))
		}
	}
	bPubDER, _ := x509.MarshalPKIXPublicKey(bPub)
	bPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: bPubDER})
	bCfg := server.NewPartyConfig("binance.com", "Binance", "Security", bPriv, bPub, string(bCertPEM), string(bPubPEM))
	bSrv := server.NewServer(bCfg)

	step(4, "Build shared TLS root and leaves for mTLS")
	// TLS for mTLS (shared root for both parties)
	rootPool, rootKey, rootCert := buildTLSRoot(t)
	aLeaf := buildLeafFromRoot(t, rootKey, rootCert, "paribu.com")
	bLeaf := buildLeafFromRoot(t, rootKey, rootCert, "binance.com")

	// Pretty-print TLS root and leaf certificates
	if rootCert != nil {
		t.Logf("\n%s%sTLS Root certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(rootCert))
	}
	if cert, err := tlsLeafCert(aLeaf); err == nil {
		t.Logf("\n%s%sTLS A leaf certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(cert))
	}
	if cert, err := tlsLeafCert(bLeaf); err == nil {
		t.Logf("\n%s%sTLS B leaf certificate%s\n%s\n", cBold, cBlue, cReset, certSummary(cert))
	}

	step(5, "Start HTTPS servers with mTLS (client cert required)")
	// Start servers with mTLS
	aTS := httptest.NewUnstartedServer(aSrv.Handler())
	setServerTLS(aTS, aLeaf, rootPool)
	aTS.StartTLS()
	defer aTS.Close()

	bTS := httptest.NewUnstartedServer(bSrv.Handler())
	setServerTLS(bTS, bLeaf, rootPool)
	bTS.StartTLS()
	defer bTS.Close()

	step(6, "Identity exchange over mTLS")
	// HTTP clients w/ client certs
	aClient := server.TLSClient(bTS.URL, aLeaf, rootPool)
	bClient := server.TLSClient(aTS.URL, bLeaf, rootPool)

	// Identity exchange (mTLS)
	var idA, idB identity.Identity
	// A gets B
	{
		req, _ := http.NewRequest("GET", bTS.URL+"/identity", nil)
		resp, err := aClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		json.NewDecoder(resp.Body).Decode(&idB)
	}
	// B gets A
	{
		req, _ := http.NewRequest("GET", aTS.URL+"/identity", nil)
		resp, err := bClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		json.NewDecoder(resp.Body).Decode(&idA)
	}
	step(7, "Seed identity pools via /admin/registerIdentity")
	// Seed identity pools via admin (test helper)
	seed := func(url string, cli *http.Client, id identity.Identity) {
		buf, _ := json.Marshal(id)
		resp, err := cli.Post(url+"/admin/registerIdentity", "application/json", bytes.NewReader(buf))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	seed(aTS.URL, bClient, idB) // A stores B
	seed(bTS.URL, aClient, idA) // B stores A

	step(8, "A -> B encrypted messaging with hybrid ECDH (per message ephemeral)")
	// A -> B messaging
	pt := []byte("hello from A to B")
	sealed, ephPub, _ := cr.EncryptMessage(aPriv, bPub, pt)
	ephB64, _ := cr.MarshalUncompressed(ephPub)
	sealedB64 := base64.StdEncoding.EncodeToString(sealed)
	ephPreview := ephB64
	if len(ephPreview) > 56 {
		ephPreview = ephPreview[:56] + "…"
	}
	t.Logf("\n%s%sA → B  | sending plaintext%s\n  text: %q\n  eph.b64: %s\n  sealed.b64.len: %d\n", cBold, cGreen, cReset, string(pt), ephPreview, len(sealedB64))

	msg := map[string]string{
		"message":       sealedB64,
		"domain":        "paribu.com",
		"ephemeral_key": ephB64,
	}
	prettyReq, _ := json.MarshalIndent(msg, "", "  ")
	t.Logf("\n%s%sA → B  | request JSON%s\n%s\n", cBold, cGreen, cReset, string(prettyReq))
	buf, _ := json.Marshal(msg)
	resp, err := aClient.Post(bTS.URL+"/messaging", "application/json", bytes.NewReader(buf))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ack map[string]string
	json.NewDecoder(resp.Body).Decode(&ack)
	ackMsgB64 := ack["message"]
	ackEphB64 := ack["ephemeral_key"]
	prettyAck, _ := json.MarshalIndent(ack, "", "  ")
	t.Logf("\n%s%sB → A  | response JSON%s\n%s\n", cBold, cMagenta, cReset, string(prettyAck))

	// Decrypt ack on A side
	ackSealed, _ := base64.StdEncoding.DecodeString(ackMsgB64)
	ackEph, _ := cr.UnmarshalUncompressed(ackEphB64)
	ackPlain, err := cr.DecryptMessage(aPriv, bPub, ackEph, ackSealed)
	if err != nil {
		t.Fatal(err)
	}
	ackEphPreview := ackEphB64
	if len(ackEphPreview) > 56 {
		ackEphPreview = ackEphPreview[:56] + "…"
	}
	t.Logf("\n%s%sB → A  | received plaintext%s\n  text: %q\n  eph.b64: %s\n  sealed.b64.len: %d\n", cBold, cMagenta, cReset, string(ackPlain), ackEphPreview, len(ackMsgB64))

	if string(ackPlain) != "ACK:"+string(pt) {
		t.Fatalf("unexpected ack: %q", string(ackPlain))
	}
}
