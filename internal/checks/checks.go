// Package checks reads the state of the web stack: services, network volumes and the TLS
// certificates served by nginx. Like the rest of the agent it only reads: system tools are run
// only to query state (systemctl show, ps), never to change anything.
package checks

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

// stackName matches the services worth watching on a web server. Anything else enabled on the
// machine (cloud-init, snapd, ...) is left alone: an alert there would be noise.
var stackName = regexp.MustCompile(`^(nginx|httpd|apache2|openresty|mysqld?|mariadb(d)?|percona.*|php(@?[0-9.]+)?(-fpm)?|php-fpm[0-9.]*|php[0-9.]+-fpm|redis(-server)?|valkey(-server)?|memcached|postgresql.*|mongod(b.*)?|node(@[0-9]+)?|pm2(-.*)?|supervisord?|docker|containerd|podman|postfix|dovecot|varnish|haproxy|sshd?|crond?|fail2ban|elasticsearch|rabbitmq(-server)?)$`)

// run executes a read-only system command with a timeout and returns its output.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

// cleanSource removes user names and passwords from a mount source
// (//user:secret@nas/share → //nas/share).
func cleanSource(s string) string {
	if i := strings.LastIndex(s, "@"); i >= 0 {
		prefix := ""
		if strings.HasPrefix(s, "//") {
			prefix = "//"
		} else if p := strings.Index(s, "://"); p >= 0 && p < i {
			prefix = s[:p+3]
		}
		return prefix + s[i+1:]
	}
	return s
}

// networkFS tells whether a file system type is a network or FUSE one.
func networkFS(fstype string) bool {
	switch fstype {
	case "nfs", "nfs4", "cifs", "smb3", "smbfs", "afpfs", "webdav", "davfs", "fuse", "s3fs",
		"sshfs", "glusterfs", "ceph", "9p", "macfuse", "osxfuse", "fusefs":
		return true
	}
	return strings.HasPrefix(fstype, "fuse.") || strings.HasPrefix(fstype, "fusefs.") || strings.HasPrefix(fstype, "macfuse")
}

// Collector keeps the state the checks need between reports.
type Collector struct {
	services Services
	volumes  Volumes
}

// Add fills services and volumes of the report; what cannot be read goes to r.Errors.
func (c *Collector) Add(r *report.Report) {
	var err error
	if r.Services, err = c.services.Collect(); err != nil {
		r.Errors = append(r.Errors, err.Error())
	}
	if r.Volumes, err = c.volumes.Collect(); err != nil {
		r.Errors = append(r.Errors, err.Error())
	}
}
