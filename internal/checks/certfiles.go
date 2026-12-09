package checks

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// The agent cannot read the certificate files: certbot keeps /etc/letsencrypt/live and archive
// at 700 root. "xwdmonitor update", which already runs as root every hour, writes the expiry of
// the certificate files used by the web server to CertFilesPath; the agent compares it with the
// certificate it is served, to tell "renewed but the web server was not reloaded" from "renewal
// broken". Only CERTIFICATE blocks are parsed and only serial and expiry are written: private
// keys are never part of the output.

// CertFilesPath is where "xwdmonitor update" writes the summary read by the agent.
func CertFilesPath() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/xwdmonitor/certfiles.json"
	}
	return "/var/lib/xwdmonitor/certfiles.json"
}

// CertFile is the first certificate of a file named by ssl_certificate / SSLCertificateFile.
type CertFile struct {
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
}

type certFiles struct {
	Written time.Time           `json:"written"`
	Files   map[string]CertFile `json:"files"`
}

// maxCertFile bounds what is read from a configured certificate path.
const maxCertFile = 1 << 20

// WriteCertFiles reads the certificate files of the nginx and Apache configuration and writes
// their expiry to CertFilesPath (meant to run as root). Errors are not fatal for the caller.
func WriteCertFiles() error {
	servers, _ := readNginx()
	apache, _ := readApache()
	servers = append(servers, apache...)
	out := certFiles{Written: time.Now().UTC(), Files: map[string]CertFile{}}
	for _, s := range servers {
		if s.cert == "" || strings.Contains(s.cert, "$") {
			continue
		}
		if _, done := out.Files[s.cert]; done {
			continue
		}
		if f, ok := readCertFile(s.cert); ok {
			out.Files[s.cert] = f
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	path := CertFilesPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readCertFile returns the first certificate of a PEM file (the leaf in fullchain.pem).
func readCertFile(path string) (CertFile, bool) {
	f, err := os.Open(path)
	if err != nil {
		return CertFile{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCertFile))
	if err != nil {
		return CertFile{}, false
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return CertFile{}, false
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return CertFile{}, false
		}
		return CertFile{Serial: c.SerialNumber.Text(16), NotAfter: c.NotAfter.UTC()}, true
	}
}

// loadCertFiles reads the summary written by "xwdmonitor update"; nil when there is none
// (agent never updated since, or not on this machine).
func loadCertFiles() map[string]CertFile {
	data, err := os.ReadFile(CertFilesPath())
	if err != nil {
		return nil
	}
	var cf certFiles
	if json.Unmarshal(data, &cf) != nil {
		return nil
	}
	return cf.Files
}
