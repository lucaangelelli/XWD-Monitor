package checks

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

// relistEvery: the list of enabled units changes rarely, their state is read at every report.
const relistEvery = 10 * time.Minute

// Services remembers which systemd units to watch between reports.
type Services struct {
	units  []unit
	listed time.Time
}

// unit is a watched systemd service and what to look for in /proc when systemd says it is
// stopped: a program started by hand (nginx launched from a shell, pm2 resurrected from a
// login) keeps the site up while its unit stays "inactive (dead)".
type unit struct {
	id      string
	program string // base name of the ExecStart program
	pm2Home string // pm2 units: PM2_HOME of the God Daemon
}

// execPath extracts the program of ExecStart ("{ path=/usr/bin/node ; argv[]=... }").
var execPath = regexp.MustCompile(`path=([^ ;]+)`)

// nodeProgram: units running a Node app are watched whatever their name.
var nodeProgram = map[string]bool{"node": true, "nodejs": true, "npm": true, "pm2": true, "yarn": true, "bun": true, "deno": true}

// Collect returns the state of the enabled stack services.
func (s *Services) Collect() ([]report.Service, error) {
	if s.units == nil || time.Since(s.listed) > relistEvery {
		units, err := enabledStackUnits()
		if err != nil {
			return nil, err
		}
		s.units, s.listed = units, time.Now()
	}
	if len(s.units) == 0 {
		return nil, nil
	}
	ids := make([]string, len(s.units))
	byID := map[string]unit{}
	for i, u := range s.units {
		ids[i] = u.id
		byID[u.id] = u
	}
	props, err := show(ids, "Id", "ActiveState", "SubState")
	if err != nil {
		return nil, err
	}
	var procs []process
	list := make([]report.Service, 0, len(props))
	for _, p := range props {
		state := p["ActiveState"]
		if sub := p["SubState"]; sub != "" && sub != state {
			state += "/" + sub
		}
		running := p["ActiveState"] == "active" || p["ActiveState"] == "reloading" || p["ActiveState"] == "activating"
		if !running {
			if procs == nil {
				procs = processes()
			}
			if runsOutside(byID[p["Id"]], procs) {
				running = true
				state = "attivo fuori da systemd (" + state + ")"
			}
		}
		list = append(list, report.Service{
			Name:     strings.TrimSuffix(p["Id"], ".service"),
			Running:  running,
			State:    state,
			Expected: true,
		})
	}
	return list, nil
}

// enabledStackUnits lists the enabled services of the web stack (see stackName) and the ones
// running a Node app. One-shot and on-demand units are skipped: they are not meant to keep running.
func enabledStackUnits() ([]unit, error) {
	out, err := run(15*time.Second, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("servizi: systemctl: %w", err)
	}
	var enabled []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[1] != "enabled" || !strings.HasSuffix(f[0], ".service") || strings.HasSuffix(f[0], "@.service") {
			continue
		}
		enabled = append(enabled, f[0])
	}
	if len(enabled) == 0 {
		return []unit{}, nil
	}
	props, err := show(enabled, "Id", "Type", "ExecStart", "TriggeredBy", "Environment")
	if err != nil {
		return nil, err
	}
	units := []unit{}
	seen := map[string]bool{}
	for _, p := range props {
		id := p["Id"]
		// TriggeredBy: started on demand by a socket or timer (podman.service), so being
		// stopped is normal.
		if id == "" || seen[id] || p["Type"] == "oneshot" || strings.TrimSpace(p["TriggeredBy"]) != "" {
			continue
		}
		program := ""
		if m := execPath.FindStringSubmatch(p["ExecStart"]); m != nil {
			program = path.Base(m[1])
		}
		if stackName.MatchString(strings.TrimSuffix(id, ".service")) || nodeProgram[program] {
			seen[id] = true
			u := unit{id: id, program: program}
			for _, kv := range strings.Fields(p["Environment"]) {
				if v, ok := strings.CutPrefix(kv, "PM2_HOME="); ok {
					u.pm2Home = v
				}
			}
			units = append(units, u)
		}
	}
	return units, nil
}

// show runs "systemctl show" for several units at once: one block of KEY=value lines per unit,
// separated by an empty line. Aliases (mysqld → mariadb) come back with the real Id.
func show(units []string, props ...string) ([]map[string]string, error) {
	args := []string{"show", "--no-pager"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	out, err := run(15*time.Second, "systemctl", append(args, units...)...)
	if err != nil {
		return nil, fmt.Errorf("servizi: systemctl show: %w", err)
	}
	var list []map[string]string
	cur := map[string]string{}
	for _, line := range strings.Split(out+"\n", "\n") {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				list = append(list, cur)
				cur = map[string]string{}
			}
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur[k] = v
		}
	}
	return list, nil
}

// process is a running program as seen in /proc (readable by any user).
type process struct {
	comm    string // name, at most 15 characters
	cmdline string // arguments joined by spaces; pm2 rewrites it ("PM2 v5.3.0: God Daemon (/root/.pm2)")
}

func processes() []process {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	list := make([]process, 0, len(dirs))
	for _, dir := range dirs {
		comm, err := os.ReadFile(dir + "/comm")
		if err != nil {
			continue
		}
		cmd, _ := os.ReadFile(dir + "/cmdline")
		list = append(list, process{
			comm:    strings.TrimSpace(string(comm)),
			cmdline: strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")),
		})
	}
	return list
}

// runsOutside says whether the program of a stopped unit is running anyway. pm2 units look for
// their God Daemon; Node apps are not matched (any node process would do); the others look for
// a process with the name of their ExecStart program (nginx, php-fpm8.2, mysqld, redis-server).
func runsOutside(u unit, procs []process) bool {
	isPM2 := u.program == "pm2" || strings.HasPrefix(u.id, "pm2-")
	if !isPM2 && (u.program == "" || nodeProgram[u.program]) {
		return false
	}
	name := u.program
	if len(name) > 15 {
		name = name[:15]
	}
	for _, p := range procs {
		if isPM2 {
			if strings.Contains(p.cmdline, "God Daemon") && (u.pm2Home == "" || strings.Contains(p.cmdline, "("+u.pm2Home+")")) {
				return true
			}
			continue
		}
		if p.comm == name {
			return true
		}
	}
	return false
}
