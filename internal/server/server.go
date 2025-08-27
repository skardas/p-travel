package server

import (
	_ "bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	_ "fmt"
	_ "log"
	"net/http"
	"sync"

	cr "securemsg/internal/crypto"
	"securemsg/internal/identity"
)

type PartyConfig struct {
	Domain       string
	Organization string
	OrgUnit      string
	// Static encryption identity
	EncPriv    *ecdsa.PrivateKey
	EncPub     *ecdsa.PublicKey
	EncCertPEM string // issued by Encryption CA
	EncPubPEM  string // PEM

	// Identity pool (known peers)
	mu    sync.RWMutex
	peers map[string]identity.Identity
}

func NewPartyConfig(domain, org, ou string, encPriv *ecdsa.PrivateKey, encPub *ecdsa.PublicKey, encCertPEM, encPubPEM string) *PartyConfig {
	return &PartyConfig{
		Domain: domain, Organization: org, OrgUnit: ou,
		EncPriv: encPriv, EncPub: encPub, EncCertPEM: encCertPEM, EncPubPEM: encPubPEM,
		peers: make(map[string]identity.Identity),
	}
}

func (pc *PartyConfig) registerPeer(id identity.Identity) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.peers[id.Domain] = id
}

func (pc *PartyConfig) getPeer(domain string) (identity.Identity, bool) {
	pc.mu.RLock()
	defer pc.mu.RUnlock()
	v, ok := pc.peers[domain]
	return v, ok
}

type Server struct {
	cfg  *PartyConfig
	mux  *http.ServeMux
	http *http.Server
}

func NewServer(cfg *PartyConfig) *Server {
	mux := http.NewServeMux()
	s := &Server{cfg: cfg, mux: mux}
	mux.HandleFunc("/identity", s.handleIdentity)
	mux.HandleFunc("/messaging", s.handleMessaging)
	// Test/admin helper to seed peer identities
	mux.HandleFunc("/admin/registerIdentity", s.handleRegisterIdentity)
	return s
}

func (s *Server) handleIdentity(w http.ResponseWriter, r *http.Request) {
	resp := identity.Identity{
		Domain:       s.cfg.Domain,
		Organization: s.cfg.Organization,
		PublicEncKey: s.cfg.EncPubPEM,
		CertEnc:      s.cfg.EncCertPEM,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleRegisterIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()

	var id identity.Identity
	if err := json.NewDecoder(r.Body).Decode(&id); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if id.Domain == "" || id.PublicEncKey == "" || id.CertEnc == "" {
		http.Error(w, "missing fields", http.StatusBadRequest)
		return
	}

	s.cfg.registerPeer(id)
	w.WriteHeader(http.StatusNoContent)
}

type msgReq struct {
	Message      string `json:"message"`       // base64(nonce||ciphertext)
	Domain       string `json:"domain"`        // sender domain
	EphemeralKey string `json:"ephemeral_key"` // base64(SEC1 uncompressed P-384)
}
type msgResp struct {
	Message      string `json:"message"`
	Domain       string `json:"domain"`
	EphemeralKey string `json:"ephemeral_key"`
}

func (s *Server) handleMessaging(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var req msgReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	peer, ok := s.cfg.getPeer(req.Domain)
	if !ok {
		http.Error(w, "unknown domain", http.StatusForbidden)
		return
	}
	// Parse sender static public key (PEM) to ecdsa.PublicKey
	block, _ := pemDecode([]byte(peer.PublicEncKey))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		http.Error(w, "bad peer public key", http.StatusBadRequest)
		return
	}
	senderStaticPub, ok2 := pub.(*ecdsa.PublicKey)
	if !ok2 {
		http.Error(w, "peer key not ECDSA", http.StatusBadRequest)
		return
	}
	// Ephemeral key
	ephPub, err := cr.UnmarshalUncompressed(req.EphemeralKey)
	if err != nil {
		http.Error(w, "bad ephemeral key", http.StatusBadRequest)
		return
	}

	// Decrypt
	sealed, err := b64(req.Message)
	if err != nil {
		http.Error(w, "bad message", http.StatusBadRequest)
		return
	}
	pt, err := cr.DecryptMessage(s.cfg.EncPriv, senderStaticPub, ephPub, sealed)
	if err != nil {
		http.Error(w, "decrypt failed", http.StatusBadRequest)
		return
	}

	// Build ACK (echo back)
	ackPlain := append([]byte("ACK:"), pt...)
	ackSealed, ackEph, err := cr.EncryptMessage(s.cfg.EncPriv, senderStaticPub, ackPlain)
	if err != nil {
		http.Error(w, "encrypt failed", http.StatusInternalServerError)
		return
	}
	ackEphB64, _ := cr.MarshalUncompressed(ackEph)
	resp := msgResp{
		Message:      toB64(ackSealed),
		Domain:       s.cfg.Domain,
		EphemeralKey: ackEphB64,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func pemDecode(b []byte) (*pemBlock, *pemBlock) {
	var block *pemBlock
	for len(b) > 0 {
		p, rest := nextPEM(b)
		if block == nil {
			block = p
		}
		if len(rest) == 0 {
			return block, nil
		}
		b = rest
	}
	return nil, nil
}

// Minimal PEM parser (avoid bringing "encoding/pem" into multiple files).
type pemBlock struct {
	Type  string
	Bytes []byte
}

func nextPEM(in []byte) (*pemBlock, []byte) {
	// Delegate to encoding/pem for correctness
	p, rest := pemDecodeStd(in)
	if p == nil {
		return nil, rest
	}
	return &pemBlock{Type: p.Type, Bytes: p.Bytes}, rest
}

func pemDecodeStd(in []byte) (*pem.Block, []byte) {
	return pem.Decode(in)
}

func toB64(b []byte) string        { return base64.StdEncoding.EncodeToString(b) }
func b64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// TLS helpers for tests
func TLSClient(serverURL string, clientCert tls.Certificate, roots *x509.CertPool) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{clientCert},
			RootCAs:      roots,
		},
	}
	return &http.Client{Transport: tr}
}

func (s *Server) Handler() http.Handler { return s.mux }
