
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// GenerateStaticP384 returns a static P-384 keypair used for CSR signing and ECDH.
func GenerateStaticP384() (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// MarshalUncompressed encodes a P-384 public key in SEC1 uncompressed format and base64.
func MarshalUncompressed(pub *ecdsa.PublicKey) (string, error) {
	b := elliptic.Marshal(elliptic.P384(), pub.X, pub.Y)
	return base64.StdEncoding.EncodeToString(b), nil
}

// UnmarshalUncompressed decodes base64(SEC1 uncompressed) into a P-384 public key.
func UnmarshalUncompressed(b64 string) (*ecdsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	x, y := elliptic.Unmarshal(elliptic.P384(), raw)
	if x == nil || y == nil {
		return nil, errors.New("invalid uncompressed P-384 key")
	}
	return &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, nil
}

// ComputeSharedSecret performs ECDH using ScalarMult and returns uncompressed point bytes.
func ComputeSharedSecret(priv *ecdsa.PrivateKey, peer *ecdsa.PublicKey) ([]byte, error) {
	x, y := priv.Curve.ScalarMult(peer.X, peer.Y, priv.D.Bytes())
	if x == nil || y == nil {
		return nil, errors.New("ecdh failed")
	}
	// Use uncompressed point to bind both coords.
	return elliptic.Marshal(priv.Curve, x, y), nil
}

// HKDF-SHA256 (extract with zero salt, expand with label). Outputs 32 bytes.
func hkdf32(ikm []byte, label []byte) []byte {
	// Extract with zero-salt
	prkMac := hmac.New(sha256.New, make([]byte, sha256.Size))
	prkMac.Write(ikm)
	prk := prkMac.Sum(nil)

	// Expand to 32 bytes
	var out, t []byte
	for i := byte(1); len(out) < 32; i++ {
		m := hmac.New(sha256.New, prk)
		m.Write(t)
		m.Write(label)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:32]
}

// DeriveAESKeyHybrid derives the AES-256 key using the hybrid rule:
// shared1 = eph × recvStatic, shared2 = senderStatic × recvStatic
func DeriveAESKeyHybrid(shared1, shared2 []byte) []byte {
	ikm := append(append([]byte{}, shared1...), shared2...)
	return hkdf32(ikm, []byte("ptravel-hybrid-ecdh-p384-v1"))
}

// EncryptGCM returns nonce||ciphertext.
func EncryptGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return append(nonce, ct...), nil
}

func DecryptGCM(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// EncryptMessage performs hybrid encryption and returns sealed (nonce|ciphertext) and the ephemeral public key.
func EncryptMessage(senderStatic *ecdsa.PrivateKey, receiverStaticPub *ecdsa.PublicKey, plaintext []byte) ([]byte, *ecdsa.PublicKey, error) {
	ephPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared1, err := ComputeSharedSecret(ephPriv, receiverStaticPub)
	if err != nil {
		return nil, nil, err
	}
	shared2, err := ComputeSharedSecret(senderStatic, receiverStaticPub)
	if err != nil {
		return nil, nil, err
	}
	key := DeriveAESKeyHybrid(shared1, shared2)
	sealed, err := EncryptGCM(key, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return sealed, &ephPriv.PublicKey, nil
}

func DecryptMessage(receiverStatic *ecdsa.PrivateKey, senderStaticPub, senderEphemeralPub *ecdsa.PublicKey, sealed []byte) ([]byte, error) {
	shared1, err := ComputeSharedSecret(receiverStatic, senderEphemeralPub)
	if err != nil {
		return nil, err
	}
	shared2, err := ComputeSharedSecret(receiverStatic, senderStaticPub)
	if err != nil {
		return nil, err
	}
	key := DeriveAESKeyHybrid(shared1, shared2)
	return DecryptGCM(key, sealed)
}
