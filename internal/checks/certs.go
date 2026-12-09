package checks

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"xwdmonitor/internal/report"
)

// maxNames bounds the work on a machine with very many virtual hosts.
const maxNames = 300

// Certs reads, for every TLS name of nginx and Apache, the certificate that the web server
// serves locally, plus how certbot renews it. It needs no privileges: the web server files and
// the certbot renewal files are readable by everyone, the keys in /etc/letsencrypt/live are
// never touched.
func Certs() ([]report.Cert, []string) {
	servers, errs := readNginx()
	apache, apacheErrs := readApache()
	servers = append(servers, apache...)
	errs = append(errs, apacheErrs...)
	type job struct {
		name, addr, lineage, file, server string
	}
	var jobs []job
	seen := map[string]bool{}
	for _, s := range servers {
		lineage := certbotLineage(s.cert)
		for _, name := range s.names {
			addr := s.addrs[0]
			key := name + "|" + portOf(addr)
			if seen[key] || len(jobs) >= maxNames {
				continue
			}
			seen[key] = true
			jobs = append(jobs, job{name, addr, lineage, s.cert, s.server})
		}
	}

	renewals := map[string]renewal{}
	files := loadCertFiles()
	list := make([]report.Cert, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, j := range jobs {
		if _, ok := renewals[j.lineage]; !ok && j.lineage != "" {
			renewals[j.lineage] = readRenewal(j.file, j.lineage)
		}
		r := renewals[j.lineage]
		port, _ := strconv.Atoi(portOf(j.addr))
		list[i] = report.Cert{Name: j.name, Port: port, Lineage: j.lineage, Authenticator: r.authenticator, Challenge: r.challenge}
		wg.Add(1)
		sem <- struct{}{}
		go func(c *report.Cert, addr, server string) {
			defer func() { <-sem; wg.Done() }()
			served(c, addr, server)
		}(&list[i], j.addr, j.server)
	}
	wg.Wait()
	for i, j := range jobs {
		markNotLoaded(&list[i], files, j.file)
	}
	sort.Slice(list, func(a, b int) bool { return list[a].Name < list[b].Name })
	return list, errs
}

// served connects to the web server as the browser of c.Name would and reads the certificate it gets.
func served(c *report.Cert, addr, server string) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: c.Name,
		// The certificate is read, not trusted: validity is checked below by name and date,
		// and a self-signed or expired one must still be reported.
		InsecureSkipVerify: true,
	})
	if err != nil {
		c.Error = fmt.Sprintf("%s non risponde su %s: %v", server, addr, err)
		return
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		c.Error = "nessun certificato"
		return
	}
	leaf := certs[0]
	notAfter := leaf.NotAfter.UTC()
	c.NotAfter = &notAfter
	c.Serial = leaf.SerialNumber.Text(16)
	c.Issuer = leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		c.Issuer = leaf.Issuer.Organization[0] + " " + leaf.Issuer.CommonName
	}
	if err := leaf.VerifyHostname(c.Name); err != nil {
		c.Error = "il certificato servito non comprende " + c.Name
	}
}

// markNotLoaded sets FileNotAfter when the configured file holds a newer certificate than the
// one served: it was renewed but the web server was not reloaded.
func markNotLoaded(c *report.Cert, files map[string]CertFile, path string) {
	f, ok := files[path]
	if !ok || c.NotAfter == nil || f.Serial == c.Serial || !f.NotAfter.After(*c.NotAfter) {
		return
	}
	t := f.NotAfter
	c.FileNotAfter = &t
}

// certbotLineage returns NAME for /etc/letsencrypt/live/NAME/fullchain.pem.
func certbotLineage(cert string) string {
	dir := filepath.Dir(cert)
	if filepath.Base(filepath.Dir(dir)) != "live" {
		return ""
	}
	return filepath.Base(dir)
}

type renewal struct {
	authenticator, challenge string
}

// readRenewal reads how certbot renews a certificate from LETSENCRYPT/renewal/NAME.conf
// (a readable file; the keys are elsewhere and never read).
func readRenewal(cert, lineage string) renewal {
	root := filepath.Dir(filepath.Dir(filepath.Dir(cert))) // /etc/letsencrypt
	data, err := os.ReadFile(filepath.Join(root, "renewal", lineage+".conf"))
	if err != nil {
		return renewal{}
	}
	var r renewal
	prefs := ""
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "authenticator":
			r.authenticator = strings.TrimSpace(v)
		case "pref_challs":
			prefs = strings.TrimSpace(v)
		}
	}
	switch {
	case strings.HasPrefix(r.authenticator, "dns"), strings.Contains(prefs, "dns"):
		r.challenge = "dns"
	case r.authenticator != "":
		r.challenge = "http"
	}
	return r
}

func portOf(addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	return port
}
