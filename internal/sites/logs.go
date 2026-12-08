package sites

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

const (
	maxRead     = 32 << 20 // di un file nuovo si leggono al massimo gli ultimi 32 MB
	maxGroups   = 30       // gruppi di errori per giorno e host
	maxMessage  = 500
	maxDetail   = 1500
	detailLines = 8
	luDays      = 14 // giorni di storico del LiveUpdate
	maxRuns     = 20
)

// follow legge le righe complete aggiunte al file dopo *offset e sposta *offset. Se il file è
// più corto di prima (ricreato) ricomincia da capo e restituisce reset = true.
func follow(path string, offset *int64, line func(string)) (reset bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if fi.Size() < *offset {
		*offset, reset = 0, true
	}
	skip := *offset == 0 && fi.Size() > maxRead
	if skip {
		*offset = fi.Size() - maxRead
	}
	if _, err := f.Seek(*offset, io.SeekStart); err != nil {
		return reset, err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		text, err := r.ReadString('\n')
		if err != nil {
			// L'ultima riga senza a capo è ancora in scrittura: si rilegge al prossimo giro.
			return reset, nil
		}
		*offset += int64(len(text))
		if skip {
			skip = false // la prima riga dopo il salto è a metà
			continue
		}
		line(strings.TrimRight(text, "\r\n"))
	}
}

func localTime(s string) (time.Time, bool) {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.Local)
	return t.UTC(), err == nil
}

// MARK: log di CodeIgniter

var (
	ciEntry  = regexp.MustCompile(`^(EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG) - (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) --> (.*)$`)
	ciNumber = regexp.MustCompile(`\d+`)
)

type ciFile struct {
	offset int64
	groups map[string]*report.LogGroup
	cur    *report.LogGroup // gruppo appena creato: le righe seguenti vanno nel suo dettaglio
	lines  int
	crit   int
	err    int
}

func (f *ciFile) update(path string) error {
	reset, err := follow(path, &f.offset, f.line)
	if reset {
		*f = ciFile{groups: map[string]*report.LogGroup{}}
		_, err = follow(path, &f.offset, f.line)
	}
	return err
}

func (f *ciFile) line(text string) {
	m := ciEntry.FindStringSubmatch(text)
	if m == nil {
		if f.cur != nil && f.lines < detailLines && len(f.cur.Detail) < maxDetail {
			f.cur.Detail = trim(f.cur.Detail+"\n"+text, maxDetail)
			f.lines++
		}
		return
	}
	f.cur = nil
	var level string
	switch m[1] {
	case "EMERGENCY", "ALERT", "CRITICAL":
		level = "critical"
		f.crit++
	case "ERROR":
		level = "error"
		f.err++
	default:
		return
	}
	t, _ := localTime(m[2])
	msg := strings.TrimSpace(m[3])
	key := level + " " + ciNumber.ReplaceAllString(msg, "#")
	g := f.groups[key]
	if g == nil {
		g = &report.LogGroup{Level: level, Message: trim(msg, maxMessage), Detail: trim(msg, maxDetail), First: t}
		f.groups[key] = g
		f.cur, f.lines = g, 0
	}
	g.Count++
	g.Last = t
}

func (f *ciFile) summary(date string) report.LogDay {
	day := report.LogDay{Date: date, Critical: f.crit, Error: f.err, Groups: []report.LogGroup{}}
	for _, g := range f.groups {
		day.Groups = append(day.Groups, *g)
	}
	sort.Slice(day.Groups, func(i, j int) bool {
		a, b := day.Groups[i], day.Groups[j]
		if a.Level != b.Level {
			return a.Level == "critical"
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Last.After(b.Last)
	})
	if len(day.Groups) > maxGroups {
		day.Groups = day.Groups[:maxGroups]
	}
	return day
}

// MARK: LiveUpdate

var (
	luLine   = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) - (.*)$`)
	luHost   = regexp.MustCompile(`^(\S+) : (done|skip|disabled|locked|blocked|error|unknown) \((\d+) s\)$`)
	luFrame  = regexp.MustCompile(`^Framework (\S+) \(([^)]*)\) : `)
	luResult = "LiveUpdate result : "
)

// luFile segue un liveupdate-AAAA-MM-GG.log dell'host.
type luFile struct {
	offset int64
	start  time.Time
	runs   []report.Run
}

func (f *luFile) line(text string) {
	m := luLine.FindStringSubmatch(text)
	if m == nil {
		return
	}
	t, ok := localTime(m[1])
	if !ok {
		return
	}
	switch msg := m[2]; {
	case strings.HasPrefix(msg, "LiveUpdate /"):
		f.start = t
	case strings.HasPrefix(msg, luResult):
		run := report.Run{Time: t, Result: strings.TrimSpace(strings.TrimPrefix(msg, luResult))}
		if !f.start.IsZero() && !t.Before(f.start) {
			run.Seconds = int(t.Sub(f.start).Seconds())
		}
		f.runs = append(f.runs, run)
		f.start = time.Time{}
	}
}

// readRuns raccoglie gli esiti degli ultimi luDays giorni dai log dell'host.
func (s *Scanner) readRuns(lu *report.LiveUpdate, logs string, seen map[string]bool) {
	files, _ := filepath.Glob(filepath.Join(logs, "liveupdate-2*.log"))
	since := time.Now().AddDate(0, 0, -luDays).Format("2006-01-02")
	sort.Strings(files)
	var runs []report.Run
	for _, path := range files {
		date := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "liveupdate-"), ".log")
		if date < since {
			continue
		}
		seen[path] = true
		f := s.lu[path]
		if f == nil {
			f = &luFile{}
			s.lu[path] = f
		}
		if reset, _ := follow(path, &f.offset, f.line); reset {
			*f = luFile{}
			follow(path, &f.offset, f.line)
		}
		runs = append(runs, f.runs...)
	}
	for i := len(runs) - 1; i >= 0; i-- {
		run := runs[i]
		if lu.Last == nil {
			lu.Last = &run
		}
		if run.Result == "done" && lu.Updated == nil {
			lu.Updated = &run.Time
		}
		if run.Result != "skip" && len(lu.Runs) < maxRuns {
			lu.Runs = append(lu.Runs, run)
		}
	}
}

// hostRun è ciò che il log del master dice di un host.
type hostRun struct {
	repository, branch string
	last               report.Run
}

// hostFile segue un liveupdate-host-AAAA-MM-GG.log di un master o manager.
type hostFile struct {
	offset             int64
	repository, branch string
	hosts              map[string]hostRun
	run                *report.Manager // ultimo giro del file
}

func (f *hostFile) line(text string) {
	m := luLine.FindStringSubmatch(text)
	if m == nil {
		return
	}
	msg := m[2]
	switch {
	case strings.HasPrefix(msg, "Starting LiveUpdate Host"):
		if t, ok := localTime(m[1]); ok {
			f.run = &report.Manager{Started: t, Result: "running"}
		}
		return
	case f.run == nil:
	case strings.HasPrefix(msg, "Stopping LiveUpdate Host"):
		f.run.Result = "done"
		if strings.HasSuffix(msg, "with errors") {
			f.run.Result = "errors"
		}
		return
	case strings.HasSuffix(msg, "installations not updated"):
		f.run.Result, f.run.Message = "aborted", trim(msg, maxMessage)
		return
	case strings.HasPrefix(msg, "Installations : "):
		f.run.Installations, _ = strconv.Atoi(strings.TrimPrefix(msg, "Installations : "))
		return
	}
	if fm := luFrame.FindStringSubmatch(msg); fm != nil {
		f.repository, f.branch = repoName(fm[1]), fm[2]
		return
	}
	if hm := luHost.FindStringSubmatch(msg); hm != nil {
		t, ok := localTime(m[1])
		if !ok {
			return
		}
		secs, _ := strconv.Atoi(hm[3])
		f.hosts[hm[1]] = hostRun{f.repository, f.branch, report.Run{Time: t, Result: hm[2], Seconds: secs}}
	}
}

// hostLogs legge gli ultimi luDays giorni dei log liveupdate-host di tutte le installazioni, e
// comunque l'ultimo di ognuna: un manager fermo da tempo dice ancora quale framework aggiorna.
// Restituisce anche i repository dei master e manager della macchina.
func (s *Scanner) hostLogs(installs []string, seen map[string]bool) (map[string]hostRun, []string, map[string]*report.Manager) {
	result := map[string]hostRun{}
	managers := map[string]*report.Manager{}
	repos := map[string]bool{}
	since := time.Now().AddDate(0, 0, -luDays).Format("2006-01-02")
	for _, dir := range installs {
		files, _ := filepath.Glob(filepath.Join(dir, "writable", "logs", "liveupdate-host-2*.log"))
		sort.Strings(files)
		for i, path := range files {
			if i < len(files)-1 && strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "liveupdate-host-"), ".log") < since {
				continue
			}
			seen[path] = true
			f := s.hosts[path]
			if f == nil {
				f = &hostFile{hosts: map[string]hostRun{}}
				s.hosts[path] = f
			}
			if reset, _ := follow(path, &f.offset, f.line); reset {
				*f = hostFile{hosts: map[string]hostRun{}}
				follow(path, &f.offset, f.line)
			}
			if f.repository != "" {
				repos[f.repository] = true
			}
			// I file sono in ordine di data: resta il giro dell'ultimo.
			if f.run != nil {
				run := *f.run
				run.Repository = f.repository
				managers[filepath.Base(dir)] = &run
			}
			for host, run := range f.hosts {
				if old, ok := result[host]; !ok || run.last.Time.After(old.last.Time) {
					result[host] = run
				}
			}
		}
	}
	for path := range s.hosts {
		if !seen[path] {
			delete(s.hosts, path)
		}
	}
	list := make([]string, 0, len(repos))
	for repo := range repos {
		list = append(list, repo)
	}
	return result, list, managers
}
