package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"time"

	cr "securemsg/internal/crypto"
	_ "securemsg/internal/identity"
	"securemsg/internal/pki"
	"securemsg/internal/server"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	var (
		domain = flag.String("domain", "party.local", "party domain")
		org    = flag.String("org", "Org", "organization")
		ou     = flag.String("ou", "Security", "org unit")

		// TLS (public) test CA and certs (for mTLS). In production you'd use real public CA.
		useSelfTLS = flag.Bool("selftls", true, "use self-signed TLS CA for testing")
		addr       = flag.String("addr", "127.0.0.1:0", "listen address")
	)
	flag.Parse()

	// --- Encryption CA (private) ---
	ca, err := pki.MakeCA()
	must(err)

	// Static P-384 for encryption identity
	encPriv, encPub, err := cr.GenerateStaticP384()
	must(err)

	// CSR + issue
	csrDER, csrPEM, err := pki.BuildCSR(encPriv, pki.PartySpec{
		CommonName: *org, Domain: *domain, Org: *org, OrgUnit: *ou, Country: "TR",
	})
	_ = csrPEM
	must(err)
	csr, err := pki.VerifyCSR(csrDER)
	must(err)
	_, encCertPEM, err := pki.IssueLeaf(ca, csr)
	must(err)

	// PEM-encode public enc key
	pubDER, err := x509.MarshalPKIXPublicKey(encPub)
	must(err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	cfg := server.NewPartyConfig(*domain, *org, *ou, encPriv, encPub, string(encCertPEM), string(pubPEM))
	srv := server.NewServer(cfg)

	ln, err := net.Listen("tcp", *addr)
	must(err)
	addrStr := ln.Addr().String()

	if *useSelfTLS {
		// Build a quick TLS root and leaf usable for both client/server auth.
		tlsRoot, tlsLeaf := makeTLSMaterials(*domain)
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{tlsLeaf},
			ClientCAs:    tlsRoot,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
		httpSrv := &http.Server{Addr: addrStr, Handler: srv.Handler(), TLSConfig: tlsCfg}
		fmt.Println("Listening (mTLS) on https://" + addrStr)
		log.Fatal(httpSrv.ServeTLS(ln, "", "")) // key/cert already in Certificates
	} else {
		httpSrv := &http.Server{Addr: addrStr, Handler: srv.Handler()}
		fmt.Println("Listening on http://" + addrStr)
		log.Fatal(httpSrv.Serve(ln))
	}
}

// makeTLSMaterials creates a test TLS root and a leaf cert with ServerAuth+ClientAuth.
func makeTLSMaterials(domain string) (*x509.CertPool, tls.Certificate) {
	// Root
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test TLS Root"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))

	// Leaf
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{"localhost", domain},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, rootCert, &leafKey.PublicKey, rootKey)

	leaf := tls.Certificate{
		Certificate: [][]byte{leafDER, rootDER},
		PrivateKey:  leafKey,
		Leaf:        nil,
	}
	return rootPool, leaf
}
