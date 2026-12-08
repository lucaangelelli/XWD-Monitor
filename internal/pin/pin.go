// Package pin gestisce il pinning del certificato dell'hub: l'hub usa un certificato
// autofirmato e chi si collega accetta solo quello con l'impronta SHA-256 attesa.
package pin

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Fingerprint è l'impronta SHA-256 di un certificato (DER), in esadecimale minuscolo.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Normalize accetta l'impronta anche con i due punti o in maiuscolo.
func Normalize(fp string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(fp))
}

// Client restituisce un client HTTPS che accetta solo il certificato con quell'impronta.
func Client(fingerprint string, timeout time.Duration) *http.Client {
	want := Normalize(fingerprint)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				// La catena non si verifica con le CA di sistema (il certificato è autofirmato):
				// la verifica è il confronto dell'impronta qui sotto.
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return fmt.Errorf("l'hub non ha presentato un certificato")
					}
					if got := Fingerprint(cs.PeerCertificates[0].Raw); got != want {
						return fmt.Errorf("certificato dell'hub non riconosciuto (impronta %s)", got)
					}
					return nil
				},
			},
			IdleConnTimeout: 90 * time.Second,
		},
	}
}
