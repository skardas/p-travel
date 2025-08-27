
package identity

type Identity struct {
	Domain       string `json:"domain"`
	Organization string `json:"organization"`
	PublicEncKey string `json:"publicenckey"` // PEM
	CertEnc      string `json:"cert_enc"`     // PEM
}
