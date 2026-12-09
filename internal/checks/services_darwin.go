package checks

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

// Services on macOS: the Homebrew services started at boot are expected; other stack processes
// found running are reported too, and the hub watches them once seen (see report.Service).
type Services struct{}

// brewPath captures the formula of a program installed by Homebrew.
var brewPath = regexp.MustCompile(`(?:/opt/homebrew|/usr/local)/(?:opt|Cellar)/([^/\s]+)/`)

// processName maps the programs of the stack run outside Homebrew to a service name.
var processName = map[string]string{
	"nginx": "nginx", "httpd": "httpd", "mysqld": "mysql", "mariadbd": "mariadb", "php-fpm": "php",
	"redis-server": "redis", "memcached": "memcached", "postgres": "postgresql", "mongod": "mongodb",
	"node": "node", "PM2": "pm2",
}

func (s *Services) Collect() ([]report.Service, error) {
	out, err := run(15*time.Second, "/bin/ps", "-axww", "-o", "command=")
	if err != nil {
		return nil, fmt.Errorf("servizi: ps: %w", err)
	}
	running := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := brewPath.FindStringSubmatch(line); m != nil {
			running[m[1]] = true
			continue
		}
		// php-fpm and nginx rename their processes ("php-fpm: master process (...)").
		program := strings.TrimSuffix(path.Base(strings.Fields(line)[0]), ":")
		if name, ok := processName[program]; ok {
			running[name] = true
		}
	}

	var list []report.Service
	expected := map[string]bool{} // formulas and their names without version
	for _, f := range launchdFormulas() {
		base, _, _ := strings.Cut(f, "@") // php@8.2 may only show up as "php-fpm: master process"
		expected[f], expected[base] = true, true
		list = append(list, report.Service{Name: f, Running: running[f] || running[base], Expected: true})
	}
	var others []string
	for name := range running {
		base, _, _ := strings.Cut(name, "@")
		if !expected[name] && stackName.MatchString(base) {
			others = append(others, name)
		}
	}
	sort.Strings(others)
	for _, name := range others {
		list = append(list, report.Service{Name: name, Running: true})
	}
	return list, nil
}

// launchdFormulas lists the Homebrew services set to start: "sudo brew services start" writes
// /Library/LaunchDaemons/homebrew.mxcl.FORMULA.plist; a user's services are in their
// LaunchAgents, read only where the folder is readable.
func launchdFormulas() []string {
	seen := map[string]bool{}
	var list []string
	for _, pattern := range []string{"/Library/LaunchDaemons/homebrew.mxcl.*.plist", "/Users/*/Library/LaunchAgents/homebrew.mxcl.*.plist"} {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "homebrew.mxcl."), ".plist")
			if !seen[name] {
				seen[name] = true
				list = append(list, name)
			}
		}
	}
	sort.Strings(list)
	return list
}
