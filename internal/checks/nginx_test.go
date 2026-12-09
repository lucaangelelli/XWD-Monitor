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
	served(&ok, addr, "nginx")
	if ok.NotAfter == nil || ok.Error != "" || ok.Serial == "" {
		t.Errorf("example.com = %+v", ok)
	}
	wrong := report.Cert{Name: "other.it"}
	served(&wrong, addr, "nginx")
	if wrong.NotAfter == nil || !strings.Contains(wrong.Error, "other.it") {
		t.Errorf("other.it = %+v", wrong)
	}
	down := report.Cert{Name: "example.com"}
	served(&down, "127.0.0.1:1", "nginx")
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

func TestApacheVhosts(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "conf"), 0o755)
	os.MkdirAll(filepath.Join(dir, "conf.d"), 0o755)
	os.WriteFile(filepath.Join(dir, "conf", "httpd.conf"), []byte("ServerRoot \""+dir+"\"\nListen 80\nIncludeOptional conf.d/*.conf\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "conf.d", "ssl.conf"), []byte(`
<VirtualHost _default_:443>
    SSLEngine on
    SSLCertificateFile /etc/pki/tls/certs/localhost.crt
</VirtualHost>
<IfModule mod_ssl.c>
<VirtualHost *:443>
    ServerName www.example.it:443
    ServerAlias example.it \
        shop.example.it
    SSLEngine on
    SSLCertificateFile /etc/letsencrypt/live/example.it/cert.pem
</VirtualHost>
</IfModule>
<VirtualHost *:80>
    ServerName plain.it
</VirtualHost>
`), 0o644)
	p := &apacheParser{root: dir, seen: map[string]bool{}}
	p.file(filepath.Join(dir, "conf", "httpd.conf"))
	if len(p.errs) > 0 {
		t.Fatal(p.errs)
	}
	if len(p.servers) != 1 {
		t.Fatalf("servers = %+v", p.servers)
	}
	s := p.servers[0]
	if !slices.Equal(s.names, []string{"www.example.it", "example.it", "shop.example.it"}) || s.addrs[0] != "127.0.0.1:443" ||
		certbotLineage(s.cert) != "example.it" || s.server != "Apache" {
		t.Errorf("server = %+v", s)
	}
}

func TestProbeDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	dir := t.TempDir()
	inner := filepath.Join(dir, "private", "share")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "private"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "private"), 0o755) })
	var v Volumes
	if _, _, ok, denied := v.probe(inner); !ok || !denied {
		t.Errorf("ok %v denied %v", ok, denied)
	}
	if _, _, ok, _ := v.probe(filepath.Join(dir, "missing")); ok {
		t.Error("missing path answers")
	}
	if total, _, ok, denied := v.probe(dir); !ok || denied || total == 0 {
		t.Errorf("plain dir: total %d ok %v denied %v", total, ok, denied)
	}
}
