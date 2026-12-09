package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// nginxConfs are the main nginx files looked for: Linux, Homebrew on Apple Silicon and on Intel.
var nginxConfs = []string{"/etc/nginx/nginx.conf", "/opt/homebrew/etc/nginx/nginx.conf", "/usr/local/etc/nginx/nginx.conf"}

// tlsServer is a server block of nginx, or a virtual host of Apache, with TLS.
type tlsServer struct {
	names  []string // server_name / ServerName and ServerAlias values that are real host names
	addrs  []string // where to connect: host:port from listen / <VirtualHost>
	cert   string   // ssl_certificate / SSLCertificateFile
	server string   // "nginx" or "Apache", for messages
}

// readNginx parses the nginx configuration (following include) and returns the server blocks
// that serve TLS. Files that cannot be read are reported in errs; the rest is still used.
func readNginx() (servers []tlsServer, errs []string) {
	for _, main := range nginxConfs {
		if _, err := os.Stat(main); err != nil {
			continue
		}
		p := &nginxParser{base: filepath.Dir(main), seen: map[string]bool{}}
		p.file(main)
		return p.servers, p.errs
	}
	return nil, nil
}

type nginxParser struct {
	base    string // relative include paths start here
	seen    map[string]bool
	servers []tlsServer
	errs    []string
	stack   []string   // open blocks: "http", "server", "location"...
	cur     *serverCtx // the server block being read
	httpCrt string     // ssl_certificate set at http level, inherited by servers
}

type serverCtx struct {
	names  []string
	listen [][]string
	cert   string
	sslOn  bool // old "ssl on;" directive: every listen of the block is TLS
}

func (p *nginxParser) file(path string) {
	if p.seen[path] || len(p.seen) > 500 {
		return
	}
	p.seen[path] = true
	data, err := os.ReadFile(path)
	if err != nil {
		p.errs = append(p.errs, fmt.Sprintf("nginx: %v", err))
		return
	}
	var stmt []string
	for _, tok := range nginxTokens(string(data)) {
		switch tok {
		case ";":
			p.directive(stmt)
			stmt = nil
		case "{":
			name := ""
			if len(stmt) > 0 {
				name = stmt[0]
			}
			p.stack = append(p.stack, name)
			if name == "server" && p.inHTTP() {
				p.cur = &serverCtx{}
			}
			stmt = nil
		case "}":
			if n := len(p.stack); n > 0 {
				if p.stack[n-1] == "server" && p.cur != nil {
					p.closeServer()
				}
				p.stack = p.stack[:n-1]
			}
			stmt = nil
		default:
			stmt = append(stmt, tok)
		}
	}
}

// inHTTP: server blocks of the stream module (TCP proxies) are not web sites.
func (p *nginxParser) inHTTP() bool {
	for _, b := range p.stack {
		if b == "stream" || b == "mail" {
			return false
		}
	}
	return true
}

func (p *nginxParser) directive(stmt []string) {
	if len(stmt) == 0 {
		return
	}
	switch stmt[0] {
	case "include":
		for _, pattern := range stmt[1:] {
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(p.base, pattern)
			}
			files, _ := filepath.Glob(pattern)
			for _, f := range files {
				p.file(f)
			}
		}
	case "server_name":
		if p.cur != nil && p.depthInServer() == 0 {
			p.cur.names = append(p.cur.names, stmt[1:]...)
		}
	case "listen":
		if p.cur != nil && len(stmt) > 1 {
			p.cur.listen = append(p.cur.listen, stmt[1:])
		}
	case "ssl":
		if p.cur != nil && len(stmt) > 1 && stmt[1] == "on" {
			p.cur.sslOn = true
		}
	case "ssl_certificate":
		if len(stmt) > 1 {
			if p.cur != nil {
				p.cur.cert = stmt[1]
			} else if len(p.stack) > 0 && p.stack[len(p.stack)-1] == "http" {
				p.httpCrt = stmt[1]
			}
		}
	}
}

// depthInServer is how many blocks (location, if...) are open inside the current server.
func (p *nginxParser) depthInServer() int {
	for i := len(p.stack) - 1; i >= 0; i-- {
		if p.stack[i] == "server" {
			return len(p.stack) - 1 - i
		}
	}
	return -1
}

func (p *nginxParser) closeServer() {
	s := p.cur
	p.cur = nil
	cert := s.cert
	if cert == "" {
		cert = p.httpCrt
	}
	var addrs []string
	for _, l := range s.listen {
		ssl := s.sslOn
		for _, opt := range l[1:] {
			if opt == "ssl" {
				ssl = true
			}
		}
		if addr, ok := listenAddr(l[0]); ok && (ssl || strings.HasSuffix(addr, ":443") && cert != "") {
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 || cert == "" {
		return
	}
	var names []string
	for _, n := range s.names {
		if hostName(n) {
			names = append(names, strings.ToLower(strings.TrimSuffix(n, ".")))
		}
	}
	if len(names) > 0 {
		p.servers = append(p.servers, tlsServer{names: names, addrs: addrs, cert: cert, server: "nginx"})
	}
}

// listenAddr turns a listen value into an address to connect to: "443", "[::]:443",
// "1.2.3.4:443" or "*:443". Unix sockets are skipped.
func listenAddr(v string) (string, bool) {
	if strings.HasPrefix(v, "unix:") {
		return "", false
	}
	host, port := "", v
	if i := strings.LastIndex(v, ":"); i >= 0 {
		host, port = v[:i], v[i+1:]
	}
	if _, err := strconv.Atoi(port); err != nil {
		// "listen example.com;" without a port means 80: not TLS.
		return "", false
	}
	switch host {
	case "", "*", "[::]", "0.0.0.0", "localhost", "[::1]":
		host = "127.0.0.1"
	}
	return host + ":" + port, true
}

// hostName keeps real names: no "_", wildcards, regular expressions, IP addresses or localhost.
func hostName(n string) bool {
	if n == "" || n == "_" || n == "localhost" || strings.ContainsAny(n, "*~$^()[]\\") || !strings.Contains(n, ".") {
		return false
	}
	if _, err := strconv.ParseFloat(strings.ReplaceAll(n, ".", ""), 64); err == nil {
		return false // 1.2.3.4
	}
	return true
}

// nginxTokens splits a configuration file into words and the ";", "{", "}" separators,
// dropping comments and handling quotes.
func nginxTokens(src string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '#':
			flush()
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			quote := c
			for i++; i < len(src) && src[i] != quote; i++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				}
				cur.WriteByte(src[i])
			}
		case c == ';' || c == '{' || c == '}':
			flush()
			toks = append(toks, string(c))
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return toks
}
