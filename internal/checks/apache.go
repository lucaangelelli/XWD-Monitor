package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// apacheConfs are the main Apache files looked for: Rocky/CentOS, Debian/Ubuntu, Homebrew.
var apacheConfs = []string{"/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf",
	"/opt/homebrew/etc/httpd/httpd.conf", "/usr/local/etc/httpd/httpd.conf"}

// readApache parses the Apache configuration (following Include and IncludeOptional) and returns
// the virtual hosts that serve TLS: port 443 or "SSLEngine on", with a certificate.
func readApache() (servers []tlsServer, errs []string) {
	for _, main := range apacheConfs {
		if _, err := os.Stat(main); err != nil {
			continue
		}
		root := filepath.Dir(main)
		if filepath.Base(root) == "conf" {
			root = filepath.Dir(root) // /etc/httpd/conf/httpd.conf → ServerRoot /etc/httpd
		}
		p := &apacheParser{root: root, seen: map[string]bool{}}
		p.file(main)
		return p.servers, p.errs
	}
	return nil, nil
}

type apacheParser struct {
	root    string // ServerRoot: relative includes start here
	seen    map[string]bool
	servers []tlsServer
	errs    []string
	vhost   *apacheVhost
}

type apacheVhost struct {
	addrs []string
	names []string
	cert  string
	ssl   bool
}

func (p *apacheParser) file(path string) {
	if p.seen[path] || len(p.seen) > 500 {
		return
	}
	p.seen[path] = true
	data, err := os.ReadFile(path)
	if err != nil {
		p.errs = append(p.errs, fmt.Sprintf("apache: %v", err))
		return
	}
	// Lines ending with a backslash continue on the next one.
	text := strings.ReplaceAll(string(data), "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p.line(line)
	}
}

func (p *apacheParser) line(line string) {
	if strings.HasPrefix(line, "</") {
		if strings.EqualFold(strings.Trim(line, "</> \t"), "VirtualHost") && p.vhost != nil {
			p.closeVhost()
		}
		return
	}
	if strings.HasPrefix(line, "<") {
		f := strings.Fields(strings.Trim(line, "<>"))
		if len(f) > 0 && strings.EqualFold(f[0], "VirtualHost") {
			p.vhost = &apacheVhost{}
			for _, a := range f[1:] {
				p.vhost.addrs = append(p.vhost.addrs, a)
			}
		}
		return // <IfModule>, <Directory>...: their content is read as if active
	}
	f := strings.Fields(line)
	args := make([]string, 0, len(f)-1)
	for _, a := range f[1:] {
		args = append(args, strings.Trim(a, `"'`))
	}
	switch strings.ToLower(f[0]) {
	case "serverroot":
		if len(args) > 0 {
			p.root = args[0]
		}
	case "include", "includeoptional":
		for _, pattern := range args {
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(p.root, pattern)
			}
			matches, _ := filepath.Glob(pattern)
			for _, m := range matches {
				if fi, err := os.Stat(m); err == nil && fi.IsDir() {
					inner, _ := filepath.Glob(filepath.Join(m, "*"))
					for _, f := range inner {
						p.file(f)
					}
					continue
				}
				p.file(m)
			}
		}
	case "servername":
		if p.vhost != nil && len(args) > 0 {
			name := args[0]
			if i := strings.Index(name, "://"); i >= 0 {
				name = name[i+3:]
			}
			if i := strings.LastIndex(name, ":"); i >= 0 {
				name = name[:i]
			}
			p.vhost.names = append([]string{name}, p.vhost.names...)
		}
	case "serveralias":
		if p.vhost != nil {
			p.vhost.names = append(p.vhost.names, args...)
		}
	case "sslengine":
		if p.vhost != nil && len(args) > 0 && strings.EqualFold(args[0], "on") {
			p.vhost.ssl = true
		}
	case "sslcertificatefile":
		if p.vhost != nil && len(args) > 0 {
			p.vhost.cert = args[0]
		}
	}
}

func (p *apacheParser) closeVhost() {
	v := p.vhost
	p.vhost = nil
	if v.cert == "" {
		return
	}
	var addrs []string
	for _, a := range v.addrs {
		if strings.HasPrefix(a, "_default_") {
			a = "*" + strings.TrimPrefix(a, "_default_")
		}
		addr, ok := listenAddr(a)
		if ok && (v.ssl || strings.HasSuffix(addr, ":443")) {
			addrs = append(addrs, addr)
		}
	}
	var names []string
	for _, n := range v.names {
		if hostName(n) {
			names = append(names, strings.ToLower(strings.TrimSuffix(n, ".")))
		}
	}
	if len(addrs) > 0 && len(names) > 0 {
		p.servers = append(p.servers, tlsServer{names: names, addrs: addrs, cert: v.cert, server: "Apache"})
	}
}
