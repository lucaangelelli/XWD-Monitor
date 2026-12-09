package hub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"xwdmonitor/internal/report"
	"xwdmonitor/internal/update"
)

// Alert kinds of the stack checks (since 0.8).
const (
	kindService = "service:"  // + service name
	kindVolume  = "volume:"   // + mount point
	kindCert    = "cert:"     // + first name of the certificate
	kindCertFor = "certname:" // + name: the web server serves a certificate that does not cover it
	kindURLs    = "urls"      // the machine's sites seen from outside
)

const (
	// downAfter: a service or volume must be down this long before the alert (a restart is not a problem).
	downAfter = 2 * time.Minute
	// urlEvery: how often the hub opens the sites from outside; an alert needs urlFails failures in a row.
	urlEvery = 2 * time.Minute
	urlFails = 2
	// Certificate days left: certbot renews at 30, so below 21 renewal has been failing for 9 days.
	certWarningDays  = 21
	certCriticalDays = 7
)

// checksState is what the hub keeps in memory about the stack checks.
type checksState struct {
	mu    sync.Mutex
	down  map[string]time.Time            // "machine|kind|name" → down since
	certs map[int64][]report.Cert         // last certificates of each machine
	urls  map[int64]map[string]*urlResult // machine → name → last check from outside
}

type urlResult struct {
	Checked time.Time `json:"checked"`
	OK      bool      `json:"ok"`
	Status  int       `json:"status,omitempty"`
	Error   string    `json:"error,omitempty"`
	Fails   int       `json:"fails"`
	Millis  int64     `json:"ms"`
}

func (h *Hub) state() *checksState {
	h.checksOnce.Do(func() {
		h.checks = &checksState{down: map[string]time.Time{}, certs: map[int64][]report.Cert{}, urls: map[int64]map[string]*urlResult{}}
	})
	return h.checks
}

// downSince records that something is down and returns since when.
func (h *Hub) downSince(m *Machine, kind string, now time.Time) time.Time {
	st := h.state()
	st.mu.Lock()
	defer st.mu.Unlock()
	key := strconv.FormatInt(m.ID, 10) + "|" + kind
	if t, ok := st.down[key]; ok {
		return t
	}
	st.down[key] = now
	return now
}

func (h *Hub) upAgain(m *Machine, kind string) {
	st := h.state()
	st.mu.Lock()
	delete(st.down, strconv.FormatInt(m.ID, 10)+"|"+kind)
	st.mu.Unlock()
}

// readFailed tells whether the agent could not read a part of the report (its error starts with prefix).
func readFailed(r *report.Report, prefix string) bool {
	for _, e := range r.Errors {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

// evaluateChecks checks services and volumes of the report. Agents before 0.8 do not send them.
func (h *Hub) evaluateChecks(m *Machine, r *report.Report, now time.Time) {
	if update.Newer("0.8.0", r.Agent) {
		return
	}
	ms, err := h.machineSettings(m.ID)
	if err != nil {
		log.Printf("settings of %s: %v", m.Name, err)
		return
	}
	learned, err := h.store.Learned(m.ID)
	if err != nil {
		log.Printf("learned items of %s: %v", m.Name, err)
		return
	}

	// Services: expected by the agent (enabled in systemd, Homebrew service at boot) or seen
	// running before. A learned service missing from the report is not running.
	if !readFailed(r, "servizi:") {
		present := map[string]report.Service{}
		watch := map[string]bool{}
		for _, s := range r.Services {
			present[s.Name] = s
			if s.Expected {
				watch[s.Name] = true
			} else if s.Running {
				watch[s.Name] = true
				if !learned["service"][s.Name] {
					if err := h.store.Learn(m.ID, "service", s.Name, now); err != nil {
						log.Printf("learned items of %s: %v", m.Name, err)
					}
				}
			}
		}
		for name := range learned["service"] {
			watch[name] = true
		}
		for name := range watch {
			kind := kindService + name
			if slices.Contains(ms.IgnoreServices, name) {
				h.upAgain(m, kind)
				continue
			}
			s, ok := present[name]
			if ok && s.Running {
				h.upAgain(m, kind)
				h.clearAlert(m, kind, fmt.Sprintf("Servizio %s di nuovo attivo", name), now)
				continue
			}
			since := h.downSince(m, kind, now)
			if now.Sub(since) < downAfter {
				continue
			}
			msg := fmt.Sprintf("Servizio %s fermo dalle %s", name, clock(since))
			if ok && s.State != "" {
				msg = fmt.Sprintf("Servizio %s fermo (%s) dalle %s", name, s.State, clock(since))
			}
			h.setAlert(m, kind, serviceLevel(name), msg, now)
		}
		h.quietMissing(m, kindService, watch, now)
	}

	// Volumes: declared in /etc/fstab or seen mounted before.
	if !readFailed(r, "volumi:") {
		present := map[string]report.Volume{}
		watch := map[string]bool{}
		for _, v := range r.Volumes {
			present[v.Mount] = v
			if v.Declared || v.Mounted {
				watch[v.Mount] = true
			}
			if v.Mounted && !learned["volume"][v.Mount] {
				if err := h.store.Learn(m.ID, "volume", v.Mount, now); err != nil {
					log.Printf("learned items of %s: %v", m.Name, err)
				}
			}
		}
		for mount := range learned["volume"] {
			watch[mount] = true
		}
		for mount := range watch {
			kind := kindVolume + mount
			if slices.Contains(ms.IgnoreVolumes, mount) {
				h.upAgain(m, kind)
				continue
			}
			v := present[mount]
			if v.Mounted && v.Responding {
				h.upAgain(m, kind)
				h.clearAlert(m, kind, fmt.Sprintf("Volume %s di nuovo montato", mount), now)
				continue
			}
			since := h.downSince(m, kind, now)
			if now.Sub(since) < downAfter {
				continue
			}
			msg := fmt.Sprintf("Volume %s non montato dalle %s", mount, clock(since))
			if v.Mounted {
				msg = fmt.Sprintf("Volume %s montato ma non risponde dalle %s", mount, clock(since))
			}
			h.setAlert(m, kind, Critical, msg, now)
		}
		h.quietMissing(m, kindVolume, watch, now)
	}
}

// supportService: services the sites do not depend on. When they stop it is a warning; every
// other service (web server, database, php-fpm, Node apps) is critical.
var supportService = regexp.MustCompile(`^(crond?|fail2ban|sshd?|postfix|dovecot|supervisord?|docker|containerd|podman|elasticsearch|rabbitmq.*)$`)

func serviceLevel(name string) Level {
	if supportService.MatchString(name) {
		return Warning
	}
	return Critical
}

// quietMissing closes silently the alerts of a kind whose item is no longer watched
// (service disabled, ignored from the app).
func (h *Hub) quietMissing(m *Machine, prefix string, watch map[string]bool, now time.Time) {
	open, err := h.store.OpenAlerts(m.ID)
	if err != nil {
		log.Printf("alerts: %v", err)
		return
	}
	for _, a := range open {
		if name, ok := strings.CutPrefix(a.Kind, prefix); ok && !watch[name] {
			h.quietAlert(m, a.Kind, now)
		}
	}
}

// MARK: certificates

// setCerts keeps the last certificates of a machine in memory (for the app and the checks from outside).
func (h *Hub) setCerts(m *Machine, certs []report.Cert) {
	st := h.state()
	st.mu.Lock()
	st.certs[m.ID] = certs
	st.mu.Unlock()
}

// certsOf returns the last certificates of a machine, reading them from the database after a restart.
func (h *Hub) certsOf(machineID int64) []report.Cert {
	st := h.state()
	st.mu.Lock()
	certs, ok := st.certs[machineID]
	st.mu.Unlock()
	if ok {
		return certs
	}
	data, err := h.store.Sites(machineID)
	if err != nil || data == nil {
		return nil
	}
	var s report.Sites
	if json.Unmarshal(data, &s) != nil {
		return nil
	}
	st.mu.Lock()
	st.certs[machineID] = s.Certs
	st.mu.Unlock()
	return s.Certs
}

// evaluateCerts checks the expiry of the certificates served by nginx or Apache. Names of the same
// certificate (same serial) make one alert. An empty list (old agent, web server config not read)
// changes nothing, so a bad read does not close and reopen the alerts.
func (h *Hub) evaluateCerts(m *Machine, certs []report.Cert, ms *machineSettings, now time.Time) {
	if len(certs) == 0 {
		return
	}
	groups := map[string][]report.Cert{}
	seen := map[string]bool{}
	for _, c := range certs {
		if slices.Contains(ms.IgnoreDomains, c.Name) {
			continue
		}
		kind := kindCertFor + c.Name
		if c.NotAfter != nil && c.Error != "" {
			seen[kind] = true
			h.setAlert(m, kind, Warning, fmt.Sprintf("Per %s il server web serve un certificato che non lo comprende", c.Name), now)
		} else if c.NotAfter != nil {
			seen[kind] = true
			h.clearAlert(m, kind, fmt.Sprintf("Per %s il server web serve di nuovo il certificato giusto", c.Name), now)
		}
		if c.NotAfter != nil {
			groups[c.Serial] = append(groups[c.Serial], c)
		}
	}
	for _, g := range groups {
		sort.Slice(g, func(a, b int) bool { return g[a].Name < g[b].Name })
		c := g[0]
		kind := kindCert + c.Name
		seen[kind] = true
		who := c.Name
		if len(g) > 1 {
			who = fmt.Sprintf("%s (e altri %d)", c.Name, len(g)-1)
		}
		left := c.NotAfter.Sub(now)
		days := int(left.Hours() / 24)
		date := c.NotAfter.In(time.Local).Format("02/01/2006")
		switch {
		case left <= 0:
			h.setAlert(m, kind, Critical, fmt.Sprintf("Certificato di %s scaduto il %s", who, date), now)
		case days < certCriticalDays:
			h.setAlert(m, kind, Critical, fmt.Sprintf("Certificato di %s scade il %s (tra %s): %s", who, date, daysText(days), certCause(c)), now)
		case days < certWarningDays:
			h.setAlert(m, kind, Warning, fmt.Sprintf("Certificato di %s scade il %s (tra %s): %s", who, date, daysText(days), certCause(c)), now)
		default:
			h.clearAlert(m, kind, fmt.Sprintf("Certificato di %s rinnovato, scade il %s", who, date), now)
		}
	}
	open, err := h.store.OpenAlerts(m.ID)
	if err != nil {
		log.Printf("alerts: %v", err)
		return
	}
	for _, a := range open {
		if (strings.HasPrefix(a.Kind, kindCert) || strings.HasPrefix(a.Kind, kindCertFor)) && !seen[a.Kind] {
			h.quietAlert(m, a.Kind, now)
		}
	}
}

// certCause says why a certificate is close to expiry: the agent knows a newer one is on disk
// when "xwdmonitor update" could read the configured file.
func certCause(c report.Cert) string {
	if c.FileNotAfter != nil && c.FileNotAfter.After(*c.NotAfter) {
		return fmt.Sprintf("è già rinnovato (scade il %s) ma il server web non è stato ricaricato", c.FileNotAfter.In(time.Local).Format("02/01/2006"))
	}
	return "il rinnovo automatico non funziona"
}

func daysText(d int) string {
	switch d {
	case 0:
		return "meno di un giorno"
	case 1:
		return "1 giorno"
	}
	return fmt.Sprintf("%d giorni", d)
}

// MARK: sites seen from outside

// urlClient opens the sites as a visitor does: normal certificate checks, redirects not followed
// (any answer below 500 means the site is up).
var urlClient = &http.Client{
	Timeout: 20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	},
}

// watchURLs opens every few minutes the sites of all machines, as found by their agents in nginx or Apache.
func (h *Hub) watchURLs(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(urlEvery):
		}
		h.checkURLs(ctx)
	}
}

func (h *Hub) checkURLs(ctx context.Context) {
	machines, err := h.store.Machines()
	if err != nil {
		log.Printf("site checks: %v", err)
		return
	}
	sem := make(chan struct{}, 8)
	for i := range machines {
		m := &machines[i]
		ms, err := h.machineSettings(m.ID)
		if err != nil {
			continue
		}
		if ms.NoOutside {
			h.dropURLs(m, time.Now().UTC())
			continue
		}
		targets := map[string]string{} // name → URL
		for _, c := range h.certsOf(m.ID) {
			if slices.Contains(ms.IgnoreDomains, c.Name) {
				continue
			}
			u := "https://" + c.Name + "/"
			if c.Port != 0 && c.Port != 443 {
				u = "https://" + net.JoinHostPort(c.Name, strconv.Itoa(c.Port)) + "/"
			}
			targets[c.Name] = u
		}
		results := make(map[string]*urlResult, len(targets))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for name, u := range targets {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				res := openURL(ctx, u)
				mu.Lock()
				results[name] = res
				mu.Unlock()
			}()
		}
		wg.Wait()
		if ctx.Err() != nil {
			return
		}
		h.saveURLs(m, results, time.Now().UTC())
	}
}

func openURL(ctx context.Context, u string) *urlResult {
	start := time.Now()
	res := &urlResult{Checked: start.UTC()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "Heartbeat site check")
	resp, err := urlClient.Do(req)
	res.Millis = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = urlError(err)
		return res
	}
	resp.Body.Close()
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode < 500
	if !res.OK {
		res.Error = fmt.Sprintf("risponde %d", resp.StatusCode)
	}
	return res
}

// urlError says in plain words why a site could not be opened.
func urlError(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var opErr *net.OpError
	var ue *url.Error
	switch {
	case errors.As(err, &dns):
		if dns.IsNotFound {
			return "nome non trovato nel DNS"
		}
		return "DNS non risponde"
	case errors.As(err, &cert):
		return "certificato non valido: " + cert.Err.Error()
	case errors.As(err, &ue) && ue.Timeout():
		return "nessuna risposta in 20 secondi"
	case errors.As(err, &opErr) && strings.Contains(opErr.Err.Error(), "refused"):
		return "connessione rifiutata"
	}
	return err.Error()
}

// saveURLs keeps the results and updates the machine's alert: one alert for all its sites, so a
// machine that goes down does not send one notification per site.
func (h *Hub) saveURLs(m *Machine, results map[string]*urlResult, now time.Time) {
	st := h.state()
	st.mu.Lock()
	prev := st.urls[m.ID]
	for name, r := range results {
		if !r.OK {
			r.Fails = 1
			if p := prev[name]; p != nil && !p.OK {
				r.Fails = p.Fails + 1
			}
		}
	}
	st.urls[m.ID] = results
	st.mu.Unlock()

	var down []string
	failing := false
	for name, r := range results {
		if r.Fails >= urlFails {
			down = append(down, name)
		}
		failing = failing || !r.OK
	}
	// First round after the hub started (results are only in memory): a failure cannot reach
	// urlFails yet, so an open alert stays as it is instead of being resolved and raised again.
	if prev == nil && failing && len(down) == 0 {
		return
	}
	sort.Strings(down)
	switch len(down) {
	case 0:
		h.clearAlert(m, kindURLs, "Siti di nuovo raggiungibili da fuori", now)
	case 1:
		h.setAlert(m, kindURLs, Critical, fmt.Sprintf("%s non raggiungibile da fuori: %s", down[0], results[down[0]].Error), now)
	default:
		list := strings.Join(down[:min(len(down), 5)], ", ")
		if len(down) > 5 {
			list += fmt.Sprintf(" e altri %d", len(down)-5)
		}
		h.setAlert(m, kindURLs, Critical, fmt.Sprintf("%d siti non raggiungibili da fuori: %s", len(down), list), now)
	}
}

// dropURLs forgets the checks from outside of a machine and closes their alert without a notification.
func (h *Hub) dropURLs(m *Machine, now time.Time) {
	st := h.state()
	st.mu.Lock()
	delete(st.urls, m.ID)
	st.mu.Unlock()
	h.quietAlert(m, kindURLs, now)
}

// MARK: view for the app

type checkItem struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	State   string `json:"state,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Watched bool   `json:"watched"` // expected or seen before
	Ignored bool   `json:"ignored"`
	Total   uint64 `json:"total,omitempty"`
	Free    uint64 `json:"free,omitempty"`
}

type domainItem struct {
	report.Cert
	Ignored bool       `json:"ignored"`
	Outside *urlResult `json:"outside,omitempty"` // last check from the hub
}

type checksView struct {
	Services []checkItem  `json:"services"`
	Volumes  []checkItem  `json:"volumes"`
	Domains  []domainItem `json:"domains"`
	Outside  bool         `json:"outside"` // the hub opens the sites from outside
}

// checksFor builds the checks of a machine for the app: what the agent sent, what is watched and
// what is ignored. Nil for agents before 0.8 that sent nothing.
func (h *Hub) checksFor(m *Machine, r *report.Report) *checksView {
	certs := h.certsOf(m.ID)
	if (r == nil || update.Newer("0.8.0", r.Agent)) && len(certs) == 0 {
		return nil
	}
	ms, err := h.machineSettings(m.ID)
	if err != nil {
		return nil
	}
	learned, _ := h.store.Learned(m.ID)
	v := &checksView{Services: []checkItem{}, Volumes: []checkItem{}, Domains: []domainItem{}, Outside: !ms.NoOutside}
	if r != nil {
		seen := map[string]bool{}
		for _, s := range r.Services {
			seen[s.Name] = true
			v.Services = append(v.Services, checkItem{Name: s.Name, OK: s.Running, State: s.State,
				Watched: s.Expected || learned["service"][s.Name] || s.Running, Ignored: slices.Contains(ms.IgnoreServices, s.Name)})
		}
		for name := range learned["service"] {
			if !seen[name] {
				v.Services = append(v.Services, checkItem{Name: name, State: "non in esecuzione", Watched: true, Ignored: slices.Contains(ms.IgnoreServices, name)})
			}
		}
		seen = map[string]bool{}
		for _, vol := range r.Volumes {
			seen[vol.Mount] = true
			detail := strings.TrimSpace(vol.FSType + " " + vol.Source)
			state := "montato"
			switch {
			case !vol.Mounted:
				state = "non montato"
			case !vol.Responding:
				state = "non risponde"
			case vol.Unchecked:
				state = "montato (l'agent non può entrare nella cartella: risposta non verificata)"
			}
			v.Volumes = append(v.Volumes, checkItem{Name: vol.Mount, OK: vol.Mounted && vol.Responding, State: state, Detail: detail,
				Watched: true, Ignored: slices.Contains(ms.IgnoreVolumes, vol.Mount), Total: vol.Total, Free: vol.Free})
		}
		for mount := range learned["volume"] {
			if !seen[mount] {
				v.Volumes = append(v.Volumes, checkItem{Name: mount, State: "non montato", Watched: true, Ignored: slices.Contains(ms.IgnoreVolumes, mount)})
			}
		}
		sort.Slice(v.Services, func(a, b int) bool { return v.Services[a].Name < v.Services[b].Name })
		sort.Slice(v.Volumes, func(a, b int) bool { return v.Volumes[a].Name < v.Volumes[b].Name })
	}
	st := h.state()
	st.mu.Lock()
	urls := st.urls[m.ID]
	for _, c := range certs {
		d := domainItem{Cert: c, Ignored: slices.Contains(ms.IgnoreDomains, c.Name)}
		if r := urls[c.Name]; r != nil {
			res := *r
			d.Outside = &res
		}
		v.Domains = append(v.Domains, d)
	}
	st.mu.Unlock()
	return v
}
