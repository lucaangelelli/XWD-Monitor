// Package sites legge le installazioni web della macchina: le cartelle della cartella degli host,
// i log di CodeIgniter, il LiveUpdate e i backup. Legge soltanto: niente comandi, niente PHP.
//
// Cose che non legge mai: il token di .liveupdate (del file tiene solo nomi dei repository e
// stato) e il contenuto dei backup (solo data e dimensione dei file).
package sites

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

// Settings arrivano dall'hub (impostate dall'app) nella risposta a ogni invio.
type Settings struct {
	Root   string   `json:"root"`   // cartella degli host; vuota = la cerca l'agent
	Ignore []string `json:"ignore"` // host da non controllare
}

func (s Settings) Equal(o Settings) bool {
	return s.Root == o.Root && slices.Equal(s.Ignore, o.Ignore)
}

// Cartelle degli host cercate in ordine: Linux, Homebrew su Apple Silicon, Homebrew su Intel.
var roots = []string{"/var/www/html", "/opt/homebrew/var/www", "/usr/local/var/www"}

// Scanner tiene la posizione raggiunta nei log, così a ogni giro legge solo le righe nuove.
type Scanner struct {
	logs  map[string]*ciFile
	lu    map[string]*luFile
	hosts map[string]*hostFile
}

func NewScanner() *Scanner {
	return &Scanner{logs: map[string]*ciFile{}, lu: map[string]*luFile{}, hosts: map[string]*hostFile{}}
}

func (s *Scanner) Scan(version string, set Settings) *report.Sites {
	r := &report.Sites{Agent: version, Time: time.Now().UTC(), Today: time.Now().Format("2006-01-02"), Root: set.Root}
	if r.Root == "" {
		for _, dir := range roots {
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
				r.Root, r.RootDetected = dir, true
				break
			}
		}
		if r.Root == "" {
			return r
		}
	}
	entries, err := os.ReadDir(r.Root)
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r
	}
	ignore := map[string]bool{}
	for _, name := range set.Ignore {
		ignore[name] = true
	}

	seen := map[string]bool{} // file di log letti in questo giro
	var installs []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !isDir(filepath.Join(r.Root, name)) {
			continue
		}
		site := report.Site{Name: name}
		dir := filepath.Join(r.Root, name)
		switch {
		case ignore[name]:
			site.Ignored = true
		case exists(filepath.Join(dir, "spark")) && isDir(filepath.Join(dir, "writable")):
			site.CodeIgniter = true
			installs = append(installs, dir)
			s.readSite(&site, dir, seen)
		}
		r.Hosts = append(r.Hosts, site)
	}

	// I master e i manager scrivono liveupdate-host-*.log con l'esito di ogni host e il
	// repository del framework: servono per gli host il cui .liveupdate non lo dice (Busstop).
	hostRuns, managed, managers := s.hostLogs(installs, seen)
	r.BackupRoots = backupRoots(installs)
	for i := range r.Hosts {
		site := &r.Hosts[i]
		if !site.CodeIgniter {
			continue
		}
		site.Manager = managers[site.Name]
		if lu := site.LiveUpdate; lu != nil {
			if h, ok := hostRuns[site.Name]; ok {
				if lu.Repository == "" {
					lu.Repository, lu.Branch = h.repository, h.branch
				}
				if lu.Last == nil || h.last.Time.After(lu.Last.Time) {
					lu.Last = &h.last
				}
			}
			// Busstop: il .liveupdate dell'installazione ha solo status=1, il framework è quello
			// del manager. Con un solo manager sulla macchina, è il suo.
			if lu.Repository == "" && len(managed) == 1 {
				lu.Repository = managed[0]
			}
			lu.Project = project(lu.Repository)
		}
		site.Backup = findBackup(r.BackupRoots, site.Name)
	}

	// Si dimenticano i log che non ci sono più (giorni passati, host tolti o ignorati).
	for path := range s.logs {
		if !seen[path] {
			delete(s.logs, path)
		}
	}
	for path := range s.lu {
		if !seen[path] {
			delete(s.lu, path)
		}
	}
	return r
}

func (s *Scanner) readSite(site *report.Site, dir string, seen map[string]bool) {
	if fi, err := os.Stat(filepath.Join(dir, "writable", "maintenance")); err == nil {
		t := fi.ModTime().UTC()
		site.Maintenance = &t
	}
	logs := filepath.Join(dir, "writable", "logs")
	now := time.Now()
	for _, day := range []time.Time{now, now.AddDate(0, 0, -1)} {
		date := day.Format("2006-01-02")
		path := filepath.Join(logs, "log-"+date+".log")
		if !exists(path) {
			continue
		}
		seen[path] = true
		f := s.logs[path]
		if f == nil {
			f = &ciFile{groups: map[string]*report.LogGroup{}}
			s.logs[path] = f
		}
		if err := f.update(path); err != nil {
			site.Errors = append(site.Errors, err.Error())
			continue
		}
		site.Logs = append(site.Logs, f.summary(date))
	}

	env := filepath.Join(dir, ".liveupdate")
	if !exists(env) {
		return
	}
	lu, err := readEnv(env)
	if err != nil {
		site.Errors = append(site.Errors, err.Error())
		lu = &report.LiveUpdate{}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "liveupdate", "blocked")); err == nil {
		lu.Blocked = strings.TrimSpace(string(data))
		if lu.Blocked == "" {
			lu.Blocked = "?"
		}
	}
	s.readRuns(lu, logs, seen)
	site.LiveUpdate = lu
}

// readEnv legge da .liveupdate solo le chiavi elencate qui: il token non viene nemmeno tenuto.
func readEnv(path string) (*report.LiveUpdate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lu := &report.LiveUpdate{}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "masterRepository":
			lu.Repository = repoName(v)
		case "masterBranch":
			lu.Branch = v
		case "customRepository":
			lu.Custom = repoName(v)
		case "customBranch":
			lu.CustomBranch = v
		case "nodeRepository":
			lu.Node = repoName(v)
		case "status":
			lu.Enabled = v == "1"
		}
	}
	return lu, nil
}

// repoName tiene proprietario/nome anche se il valore fosse un indirizzo (eventuali credenziali
// nell'indirizzo restano fuori).
func repoName(v string) string {
	v = strings.TrimSuffix(strings.TrimSpace(v), ".git")
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
		if at := strings.LastIndex(v, "@"); at >= 0 {
			v = v[at+1:]
		}
		if slash := strings.Index(v, "/"); slash >= 0 {
			v = v[slash+1:]
		}
	}
	return v
}

// project è il nome del repository senza proprietario: "xwebdesign/XWD2-Framework" → "XWD2-Framework".
func project(repo string) string {
	if repo == "" {
		return ""
	}
	return repo[strings.LastIndex(repo, "/")+1:]
}

var bkpRoot = regexp.MustCompile(`define\(\s*'MASTER_BKPROOT'\s*,\s*'([^']+)'`)

// backupRoots raccoglie i MASTER_BKPROOT delle installazioni che hanno davvero una cartella dump.
func backupRoots(installs []string) []string {
	found := map[string]bool{}
	for _, dir := range installs {
		data, err := os.ReadFile(filepath.Join(dir, "app", "Config", "Constants.php"))
		if err != nil {
			continue
		}
		if m := bkpRoot.FindSubmatch(data); m != nil {
			root := filepath.Clean(string(m[1]))
			if isDir(filepath.Join(root, "dump")) {
				found[root] = true
			}
		}
	}
	list := make([]string, 0, len(found))
	for root := range found {
		list = append(list, root)
	}
	sort.Strings(list)
	return list
}

// findBackup cerca i dump dell'host: XWD2 usa il nome della cartella, Busstop il nome del
// database, che è la prima parte del nome (c10026.bs.it → c10026).
func findBackup(roots []string, name string) *report.Backup {
	names := []string{name}
	if first, _, ok := strings.Cut(name, "."); ok {
		names = append(names, first)
	}
	for _, root := range roots {
		for _, n := range names {
			dir := filepath.Join(root, "dump", n)
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			b := &report.Backup{Folder: dir}
			for _, e := range entries {
				if !strings.HasSuffix(e.Name(), ".sql") && !strings.HasSuffix(e.Name(), ".sql.gz") {
					continue
				}
				fi, err := e.Info()
				if err != nil {
					continue
				}
				b.Dumps++
				if b.Last == nil || fi.ModTime().After(b.Last.Time) {
					b.Last = &report.BackupFile{Name: e.Name(), Time: fi.ModTime().UTC(), Size: fi.Size()}
				}
			}
			if fi, err := os.Stat(filepath.Join(root, "webstorage", n+".tgz")); err == nil {
				b.Storage = &report.BackupFile{Name: n + ".tgz", Time: fi.ModTime().UTC(), Size: fi.Size()}
			}
			return b
		}
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
