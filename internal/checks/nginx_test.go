package checks

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"xwdmonitor/internal/report"
)

func TestNginxServers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("nginx.conf", `
user nginx; # comment
events {}
http {
    include conf.d/*.conf;
    server { listen 80 default_server; server_name _; }
}
stream { server { listen 3307 ssl; ssl_certificate /x.pem; } }
`)
	write("conf.d/a.conf", `
server {
    listen 443 ssl http2;
    listen [::]:443 ssl;
    server_name example.it www.example.it *.example.it;
    ssl_certificate "/etc/letsencrypt/live/example.it/fullchain.pem";
    location / { server_name ignored.it; }
}
server {
    listen 80;
    server_name plain.it;
}
server {
    listen 8443;
    ssl on;
    server_name old.it 10.0.0.1 localhost;
    ssl_certificate /etc/ssl/old.pem;
}
`)
	p := &nginxParser{base: dir, seen: map[string]bool{}}
	p.file(filepath.Join(dir, "nginx.conf"))
	if len(p.errs) > 0 {
		t.Fatal(p.errs)
	}
	if len(p.servers) != 2 {
		t.Fatalf("servers = %+v", p.servers)
	}
	a := p.servers[0]
	if !slices.Equal(a.names, []string{"example.it", "www.example.it"}) || a.addrs[0] != "127.0.0.1:443" ||
		certbotLineage(a.cert) != "example.it" {
		t.Errorf("first server = %+v", a)
	}
	b := p.servers[1]
	if !slices.Equal(b.names, []string{"old.it"}) || b.addrs[0] != "127.0.0.1:8443" || certbotLineage(b.cert) != "" {
		t.Errorf("second server = %+v", b)
	}
}

func TestRenewal(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "renewal"), 0o755)
	os.WriteFile(filepath.Join(dir, "renewal", "a.it.conf"), []byte("[renewalparams]\nauthenticator = dns-cloudflare\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "renewal", "b.it.conf"), []byte("[renewalparams]\nauthenticator = webroot\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "renewal", "c.it.conf"), []byte("authenticator = manual\npref_challs = dns-01,\n"), 0o644)
	for lineage, want := range map[string]string{"a.it": "dns", "b.it": "http", "c.it": "dns", "missing": ""} {
		r := readRenewal(filepath.Join(dir, "live", lineage, "fullchain.pem"), lineage)
		if r.challenge != want {
			t.Errorf("%s: challenge %q, want %q", lineage, r.challenge, want)
		}
	}
}

func TestServed(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler()) // certificate for example.com
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	ok := report.Cert{Name: "example.com"}
	served(&ok, addr)
	if ok.NotAfter == nil || ok.Error != "" || ok.Serial == "" {
		t.Errorf("example.com = %+v", ok)
	}
	wrong := report.Cert{Name: "other.it"}
	served(&wrong, addr)
	if wrong.NotAfter == nil || !strings.Contains(wrong.Error, "other.it") {
		t.Errorf("other.it = %+v", wrong)
	}
	down := report.Cert{Name: "example.com"}
	served(&down, "127.0.0.1:1")
	if down.NotAfter != nil || down.Error == "" {
		t.Errorf("closed port = %+v", down)
	}
}

func TestCleanSource(t *testing.T) {
	for in, want := range map[string]string{
		"//luca:secret@nas.local/share": "//nas.local/share",
		"//nas/share":                   "//nas/share",
		"s3fs":                          "s3fs",
		"nas:/volume1/web":              "nas:/volume1/web",
	} {
		if got := cleanSource(in); got != want {
			t.Errorf("cleanSource(%q) = %q, want %q", in, got, want)
		}
	}
}
