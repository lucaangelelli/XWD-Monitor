package checks

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

// relistEvery: the list of enabled units changes rarely, their state is read at every report.
const relistEvery = 10 * time.Minute

// Services remembers which systemd units to watch between reports.
type Services struct {
	units  []string
	listed time.Time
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
	props, err := show(s.units, "Id", "ActiveState", "SubState")
	if err != nil {
		return nil, err
	}
	list := make([]report.Service, 0, len(props))
	for _, p := range props {
		state := p["ActiveState"]
		if sub := p["SubState"]; sub != "" && sub != state {
			state += "/" + sub
		}
		list = append(list, report.Service{
			Name:     strings.TrimSuffix(p["Id"], ".service"),
			Running:  p["ActiveState"] == "active" || p["ActiveState"] == "reloading" || p["ActiveState"] == "activating",
			State:    state,
			Expected: true,
		})
	}
	return list, nil
}

// enabledStackUnits lists the enabled services of the web stack (see stackName) and the ones
// running a Node app. One-shot and on-demand units are skipped: they are not meant to keep running.
func enabledStackUnits() ([]string, error) {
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
		return []string{}, nil
	}
	props, err := show(enabled, "Id", "Type", "ExecStart", "TriggeredBy")
	if err != nil {
		return nil, err
	}
	units := []string{}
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
			units = append(units, id)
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
