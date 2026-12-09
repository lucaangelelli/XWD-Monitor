package report

import "time"

// Service is a service of the web stack (nginx, MySQL, php-fpm, Node apps...).
//
// On Linux the agent lists the stack services enabled in systemd: Expected is true and the hub
// alerts when one stops. On macOS Expected is true for the Homebrew services started at boot
// (/Library/LaunchDaemons/homebrew.mxcl.*); stack processes found running without one are sent
// with Expected false, and the hub starts watching them once it has seen them running.
type Service struct {
	Name     string `json:"name"` // systemd unit without ".service", or Homebrew formula
	Running  bool   `json:"running"`
	State    string `json:"state,omitempty"` // systemd ActiveState/SubState, e.g. "failed"
	Expected bool   `json:"expected"`
}

// Volume is a network or FUSE file system (s3fs bucket, NFS, SMB share). Declared means it is
// listed in /etc/fstab (without noauto), so it must be mounted; the others are sent only while
// mounted, and the hub expects them once seen.
type Volume struct {
	Mount      string `json:"mount"`
	FSType     string `json:"fstype,omitempty"`
	Source     string `json:"source,omitempty"` // without user names or passwords
	Declared   bool   `json:"declared"`
	Mounted    bool   `json:"mounted"`
	Responding bool   `json:"responding"` // statfs answered in time (a stale s3fs/SMB mount hangs)
	// Unchecked: the agent may not reach the mount point (e.g. a share inside a user's home on
	// macOS), so Responding only means it is mounted. Since 0.8.3.
	Unchecked bool   `json:"unchecked,omitempty"`
	Total     uint64 `json:"total,omitempty"`
	Free      uint64 `json:"free,omitempty"`
}

// Cert is the certificate that the local nginx serves for one server_name, read by connecting
// to it with that name (SNI): it is what visitors get, even when certbot renewed the files and
// nginx was not reloaded.
type Cert struct {
	Name          string     `json:"name"`                    // server_name
	Port          int        `json:"port"`                    // nginx listen port
	Lineage       string     `json:"lineage,omitempty"`       // certbot certificate name (/etc/letsencrypt/live/NAME)
	Authenticator string     `json:"authenticator,omitempty"` // from the certbot renewal file: webroot, nginx, dns-…, manual
	Challenge     string     `json:"challenge,omitempty"`     // "dns" or "http"
	Issuer        string     `json:"issuer,omitempty"`
	Serial        string     `json:"serial,omitempty"` // groups the names of the same certificate
	NotAfter      *time.Time `json:"not_after,omitempty"`
	// FileNotAfter is the expiry of the certificate in the configured file, when it is newer
	// than the served one: renewed, but the web server was not reloaded.
	FileNotAfter *time.Time `json:"file_not_after,omitempty"`
	Error        string     `json:"error,omitempty"` // nginx did not answer, or the certificate does not cover the name
}
