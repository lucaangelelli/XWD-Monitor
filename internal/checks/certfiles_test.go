package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xwdmonitor/internal/report"
)

func TestReadCertFile(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0xabc), NotBefore: notAfter.AddDate(0, 0, -90), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	// A combined file with the key first: only the certificate is used.
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not read")})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	os.WriteFile(path, data, 0o644)

	f, ok := readCertFile(path)
	if !ok || f.Serial != "abc" || !f.NotAfter.Equal(notAfter) {
		t.Fatalf("readCertFile = %+v, %v", f, ok)
	}
	if _, ok := readCertFile(path + ".missing"); ok {
		t.Error("missing file read")
	}

	old := notAfter.AddDate(0, 0, -60)
	stale := report.Cert{Name: "a.it", Serial: "123", NotAfter: &old}
	markNotLoaded(&stale, map[string]CertFile{path: f}, path)
	if stale.FileNotAfter == nil || !stale.FileNotAfter.Equal(notAfter) {
		t.Errorf("stale = %+v", stale)
	}
	loaded := report.Cert{Name: "a.it", Serial: "abc", NotAfter: &notAfter}
	markNotLoaded(&loaded, map[string]CertFile{path: f}, path)
	other := report.Cert{Name: "a.it", Serial: "123", NotAfter: &old}
	markNotLoaded(&other, nil, path)
	if loaded.FileNotAfter != nil || other.FileNotAfter != nil {
		t.Errorf("loaded = %+v, no summary = %+v", loaded, other)
	}
}
