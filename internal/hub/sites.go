package hub

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

const maxSitesSize = 4 << 20

// Impostazioni modificabili dall'app. Scope: "general" (machine_id 0, host ""), "machine"
// (host ""), "host". Un valore uguale al predefinito non si salva: vale "rilevato/predefinito".
type settingDef struct {
	scope string
	def   string
	check func(string) error
}

var settingDefs = map[string]settingDef{
	"backup_hours":        {"general", "26", intBetween(1, 24*14)},
	"maintenance_minutes": {"general", "30", intBetween(5, 24*60)},
	"liveupdate_days":     {"general", "8", intBetween(1, 60)}, // 8: anche i giri settimanali (BS1 venerdì e sabato)
	"root":                {"machine", "", absPath},
	"monitor":             {"host", "1", oneOf("0", "1")},
	"logs_read":           {"host", "", timestamp}, // errori di CodeIgniter letti fino a quest'ora
	// Since 0.8, scope "item": Host holds a service, a mount point or a domain; "0" = not watched.
	"service_monitor": {"item", "1", oneOf("0", "1")},
	"volume_monitor":  {"item", "1", oneOf("0", "1")},
	"domain_monitor":  {"item", "1", oneOf("0", "1")},
	// Since 0.8.2: "0" = the hub does not open the machine's sites from outside (e.g. sites
	// reachable only through a VPN). Certificates are still checked by the agent.
	"outside_check": {"machine", "1", oneOf("0", "1")},
}

func intBetween(lo, hi int) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("serve un numero tra %d e %d", lo, hi)
		}
		return nil
	}
}

func absPath(v string) error {
	if !strings.HasPrefix(v, "/") || path.Clean(v) != v {
		return errors.New("serve un percorso completo, per esempio /var/www/html")
	}
	return nil
}

func timestamp(v string) error {
	if _, err := time.Parse(time.RFC3339, v); err != nil {
		return errors.New("serve un'ora in formato RFC 3339")
	}
	return nil
}

func oneOf(values ...string) func(string) error {
	return func(v string) error {
		for _, ok := range values {
			if v == ok {
				return nil
			}
		}
		return fmt.Errorf("valori ammessi: %s", strings.Join(values, ", "))
	}
}

// machineSettings sono le impostazioni effettive per una macchina.
type machineSettings struct {
	Root               string               `json:"root"`   // vuota = la cerca l'agent
	Ignore             []string             `json:"ignore"` // host con monitor = 0
	BackupHours        int                  `json:"backup_hours"`
	MaintenanceMinutes int                  `json:"maintenance_minutes"`
	LiveUpdateDays     int                  `json:"liveupdate_days"` // giro di master e manager più vecchio di così
	LogsRead           map[string]time.Time `json:"logs_read"`       // host → errori letti fino a quest'ora
	// Services, volumes and domains the user chose not to watch.
	IgnoreServices []string `json:"ignore_services"`
	IgnoreVolumes  []string `json:"ignore_volumes"`
	IgnoreDomains  []string `json:"ignore_domains"`
	NoOutside      bool     `json:"no_outside"` // sites not opened from outside
}

func (h *Hub) machineSettings(machineID int64) (*machineSettings, error) {
	list, err := h.store.Settings(machineID)
	if err != nil {
		return nil, err
	}
	ms := &machineSettings{Ignore: []string{}, LogsRead: map[string]time.Time{},
		IgnoreServices: []string{}, IgnoreVolumes: []string{}, IgnoreDomains: []string{}}
	ms.BackupHours, _ = strconv.Atoi(settingDefs["backup_hours"].def)
	ms.MaintenanceMinutes, _ = strconv.Atoi(settingDefs["maintenance_minutes"].def)
	ms.LiveUpdateDays, _ = strconv.Atoi(settingDefs["liveupdate_days"].def)
	for _, v := range list {
		switch v.Key {
		case "backup_hours":
			ms.BackupHours, _ = strconv.Atoi(v.Value)
		case "maintenance_minutes":
			ms.MaintenanceMinutes, _ = strconv.Atoi(v.Value)
		case "liveupdate_days":
			ms.LiveUpdateDays, _ = strconv.Atoi(v.Value)
		case "root":
			ms.Root = v.Value
		case "outside_check":
			ms.NoOutside = v.Value == "0"
		case "monitor":
			if v.Value == "0" {
				ms.Ignore = append(ms.Ignore, v.Host)
			}
		case "logs_read":
			if t, err := time.Parse(time.RFC3339, v.Value); err == nil {
				ms.LogsRead[v.Host] = t
			}
		case "service_monitor", "volume_monitor", "domain_monitor":
			if v.Value != "0" {
				break
			}
			switch v.Key {
			case "service_monitor":
				ms.IgnoreServices = append(ms.IgnoreServices, v.Host)
			case "volume_monitor":
				ms.IgnoreVolumes = append(ms.IgnoreVolumes, v.Host)
			default:
				ms.IgnoreDomains = append(ms.IgnoreDomains, v.Host)
			}
		}
	}
	return ms, nil
}

// handleSites riceve dall'agent lo stato delle installazioni web e risponde con le impostazioni
// che l'agent deve usare (cartella degli host, host da ignorare).
func (h *Hub) handleSites(w http.ResponseWriter, r *http.Request) {
	m, err := h.store.MachineByToken(bearer(r))
	if errors.Is(err, errNotFound) {
		http.Error(w, "token non valido", http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Printf("installazioni: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	var s report.Sites
	if err := json.NewDecoder(io.LimitReader(r.Body, maxSitesSize)).Decode(&s); err != nil {
		http.Error(w, "dati non validi", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	data, _ := json.Marshal(s)
	if err := h.store.SaveSites(m.ID, now, data); err != nil {
		log.Printf("installazioni di %s: %v", m.Name, err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	ms, err := h.machineSettings(m.ID)
	if err != nil {
		log.Printf("impostazioni di %s: %v", m.Name, err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"root": ms.Root, "ignore": ms.Ignore})
	if len(s.Certs) > 0 {
		h.setCerts(m, s.Certs)
	}
	h.evaluateSites(m, &s, ms, now)
}

type sitesView struct {
	Sites    *json.RawMessage `json:"sites,omitempty"`
	Settings *machineSettings `json:"settings"`
	History  []SettingChange  `json:"history"`
}

// handleMachineSites dà all'app le installazioni web della macchina con le impostazioni.
func (h *Hub) handleMachineSites(w http.ResponseWriter, r *http.Request) {
	m := h.machineFromPath(w, r)
	if m == nil {
		return
	}
	v := sitesView{}
	data, err := h.store.Sites(m.ID)
	if err == nil && data != nil {
		raw := json.RawMessage(data)
		v.Sites = &raw
	}
	if err == nil {
		v.Settings, err = h.machineSettings(m.ID)
	}
	if err == nil {
		v.History, err = h.store.SettingsLog(m.ID, 50)
	}
	if err != nil {
		log.Printf("installazioni: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	writeJSON(w, v)
}

// handleGeneralSettings dà all'app le impostazioni generali.
func (h *Hub) handleGeneralSettings(w http.ResponseWriter, r *http.Request) {
	ms, err := h.machineSettings(0)
	var history []SettingChange
	if err == nil {
		history, err = h.store.SettingsLog(0, 50)
	}
	if err != nil {
		log.Printf("impostazioni: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"backup_hours": ms.BackupHours, "maintenance_minutes": ms.MaintenanceMinutes,
		"liveupdate_days": ms.LiveUpdateDays, "history": history})
}

type settingRequest struct {
	MachineID int64   `json:"machine_id"`
	Host      string  `json:"host"`
	Key       string  `json:"key"`
	Value     *string `json:"value"` // null = torna al valore rilevato o predefinito
}

// handleSetSetting cambia un'impostazione dall'app e la registra nello storico.
func (h *Hub) handleSetSetting(w http.ResponseWriter, r *http.Request) {
	_, user, err := h.store.UserByToken(bearer(r))
	if err != nil {
		http.Error(w, "token non valido", http.StatusUnauthorized)
		return
	}
	var req settingRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "richiesta non valida", http.StatusBadRequest)
		return
	}
	def, ok := settingDefs[req.Key]
	if !ok {
		http.Error(w, "impostazione sconosciuta", http.StatusBadRequest)
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	switch def.scope {
	case "general":
		req.MachineID, req.Host = 0, ""
	case "machine":
		req.Host = ""
	case "host":
		if req.Host == "" || strings.ContainsAny(req.Host, "/:") {
			http.Error(w, "host non valido", http.StatusBadRequest)
			return
		}
	case "item":
		if req.Host == "" || len(req.Host) > 255 || strings.ContainsFunc(req.Host, func(r rune) bool { return r < ' ' }) {
			http.Error(w, "nome non valido", http.StatusBadRequest)
			return
		}
	}
	var m *Machine
	if def.scope != "general" {
		if m, err = h.store.Machine(req.MachineID); err != nil {
			http.Error(w, "macchina non trovata", http.StatusNotFound)
			return
		}
	}
	if req.Value != nil {
		v := strings.TrimSpace(*req.Value)
		if v == def.def {
			req.Value = nil
		} else if err := def.check(v); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		} else {
			req.Value = &v
		}
	}
	changed, err := h.store.SetSetting(user, Setting{MachineID: req.MachineID, Host: req.Host, Key: req.Key}, req.Value)
	if err != nil {
		log.Printf("impostazioni: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	if changed {
		value := "predefinito"
		if req.Value != nil {
			value = *req.Value
		}
		log.Printf("impostazione %s cambiata da %s: macchina %d host %q → %s", req.Key, user, req.MachineID, req.Host, value)
		// Un host da ignorare perde subito i suoi avvisi, senza notifiche.
		if req.Key == "monitor" && req.Value != nil && m != nil {
			h.quietSiteAlerts(m, func(host string) bool { return host == req.Host }, time.Now().UTC())
		}
		// Errori segnati come letti: l'avviso si chiude subito se non ce ne sono di nuovi.
		if req.Key == "logs_read" && m != nil {
			h.reevaluateSites(m)
		}
		// A service, volume or domain no longer watched loses its alerts at once, silently.
		if m != nil && req.Value != nil {
			switch req.Key {
			case "service_monitor":
				h.quietAlert(m, kindService+req.Host, time.Now().UTC())
			case "volume_monitor":
				h.quietAlert(m, kindVolume+req.Host, time.Now().UTC())
			case "domain_monitor":
				h.reevaluateSites(m)
			case "outside_check":
				h.dropURLs(m, time.Now().UTC())
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// MARK: avvisi

// Gli avvisi delle installazioni sono "site:<host>:<tipo>".
const kindSite = "site:"

func siteKind(host, what string) string { return kindSite + host + ":" + what }

// evaluateSites controlla le installazioni: LiveUpdate bloccato e backup vecchio sono critici;
// LiveUpdate non riuscito, giro del master o manager fermo o interrotto, manutenzione lunga e
// errori CRITICAL di oggi sono "attenzione".
// Gli host ignorati, spariti o senza CodeIgniter non hanno avvisi.
func (h *Hub) evaluateSites(m *Machine, s *report.Sites, ms *machineSettings, now time.Time) {
	watched := map[string]bool{}
	ignored := map[string]bool{}
	for _, host := range ms.Ignore {
		ignored[host] = true
	}
	for i := range s.Hosts {
		site := &s.Hosts[i]
		if site.Ignored || ignored[site.Name] || !site.CodeIgniter {
			continue
		}
		watched[site.Name] = true
		name := site.Name

		if lu := site.LiveUpdate; lu != nil {
			kind := siteKind(name, "lu-blocked")
			if lu.Blocked != "" {
				h.setAlert(m, kind, Critical, fmt.Sprintf("%s: LiveUpdate bloccato dal %s, va ripristinato il database", name, lu.Blocked), now)
			} else {
				h.clearAlert(m, kind, name+": LiveUpdate sbloccato", now)
			}
			kind = siteKind(name, "lu-error")
			if lu.Last != nil && lu.Last.Result == "error" {
				h.setAlert(m, kind, Warning, fmt.Sprintf("%s: LiveUpdate non riuscito alle %s", name, clock(lu.Last.Time)), now)
			} else if lu.Last != nil {
				h.clearAlert(m, kind, fmt.Sprintf("%s: LiveUpdate di nuovo regolare (%s alle %s)", name, lu.Last.Result, clock(lu.Last.Time)), now)
			}
		}

		// Giro del master o manager: se non parte più, nessuna installazione si aggiorna.
		if run := site.Manager; run != nil {
			kind := siteKind(name, "lu-host")
			switch {
			case now.Sub(run.Started) > time.Duration(ms.LiveUpdateDays)*24*time.Hour:
				h.setAlert(m, kind, Warning, fmt.Sprintf("%s: il LiveUpdate delle installazioni non parte dal %s", name,
					run.Started.In(time.Local).Format("02/01 alle 15:04")), now)
			case run.Result == "aborted":
				h.setAlert(m, kind, Warning, fmt.Sprintf("%s: LiveUpdate delle installazioni interrotto alle %s (%s)", name, clock(run.Started), run.Message), now)
			default:
				h.clearAlert(m, kind, fmt.Sprintf("%s: LiveUpdate delle installazioni di nuovo regolare (giro delle %s)", name, clock(run.Started)), now)
			}
		}

		kind := siteKind(name, "maintenance")
		if site.Maintenance != nil && now.Sub(*site.Maintenance) >= time.Duration(ms.MaintenanceMinutes)*time.Minute {
			h.setAlert(m, kind, Warning, fmt.Sprintf("%s: in manutenzione dalle %s", name, clock(*site.Maintenance)), now)
		} else if site.Maintenance == nil {
			h.clearAlert(m, kind, name+": manutenzione finita", now)
		}

		if b := site.Backup; b != nil {
			kind := siteKind(name, "backup")
			limit := time.Duration(ms.BackupHours) * time.Hour
			switch {
			case b.Last == nil:
				h.setAlert(m, kind, Critical, fmt.Sprintf("%s: nessun backup del database in %s", name, b.Folder), now)
			case now.Sub(b.Last.Time) > limit:
				h.setAlert(m, kind, Critical, fmt.Sprintf("%s: ultimo backup del database del %s", name, b.Last.Time.In(time.Local).Format("02/01 alle 15:04")), now)
			default:
				h.clearAlert(m, kind, fmt.Sprintf("%s: backup del database di nuovo regolare (%s)", name, clock(b.Last.Time)), now)
			}
		}

		// Errori CRITICAL di CodeIgniter: al massimo una notifica al giorno per host. L'avviso
		// resta aperto finché ci sono errori nel log di oggi e si chiude senza notifica; dopo
		// "Segna come letti" contano solo gli errori arrivati dopo.
		kind = siteKind(name, "ci-critical")
		critical := 0
		read, hasRead := ms.LogsRead[name]
		for _, day := range site.Logs {
			if day.Date == s.Today {
				critical, _ = unread(day, read)
			}
		}
		if critical > 0 {
			text := "1 errore CRITICAL"
			if critical > 1 {
				text = fmt.Sprintf("%d errori CRITICAL", critical)
			}
			if hasRead {
				text += " nuovi"
				if critical == 1 {
					text = "1 errore CRITICAL nuovo"
				}
			}
			h.setAlert(m, kind, Warning, fmt.Sprintf("%s: %s oggi nel log di CodeIgniter", name, text), now)
		} else {
			h.quietAlert(m, kind, now)
		}
	}
	h.quietSiteAlerts(m, func(host string) bool { return !watched[host] }, now)
	h.evaluateCerts(m, s.Certs, ms, now)
}

// unread conta gli errori di un giorno arrivati dopo read: i gruppi visti di nuovo dopo
// quell'ora contano per intero. Senza read contano tutti.
func unread(day report.LogDay, read time.Time) (critical, errs int) {
	if read.IsZero() {
		return day.Critical, day.Error
	}
	for _, g := range day.Groups {
		if !g.Last.After(read) {
			continue
		}
		if g.Level == "critical" {
			critical += g.Count
		} else {
			errs += g.Count
		}
	}
	return critical, errs
}

// reevaluateSites rifà i controlli sull'ultimo stato ricevuto, dopo un cambio dall'app.
func (h *Hub) reevaluateSites(m *Machine) {
	data, err := h.store.Sites(m.ID)
	if err != nil || data == nil {
		return
	}
	var s report.Sites
	if json.Unmarshal(data, &s) != nil {
		return
	}
	ms, err := h.machineSettings(m.ID)
	if err != nil {
		log.Printf("impostazioni di %s: %v", m.Name, err)
		return
	}
	h.evaluateSites(m, &s, ms, time.Now().UTC())
}

// quietSiteAlerts chiude senza notifica gli avvisi degli host scelti da match.
func (h *Hub) quietSiteAlerts(m *Machine, match func(host string) bool, now time.Time) {
	open, err := h.store.OpenAlerts(m.ID)
	if err != nil {
		log.Printf("avvisi: %v", err)
		return
	}
	for _, a := range open {
		rest, ok := strings.CutPrefix(a.Kind, kindSite)
		if !ok {
			continue
		}
		host := rest[:max(0, strings.LastIndex(rest, ":"))]
		if match(host) {
			h.quietAlert(m, a.Kind, now)
		}
	}
}

// quietAlert chiude l'avviso senza notificarlo.
func (h *Hub) quietAlert(m *Machine, kind string, now time.Time) {
	open, err := h.store.OpenAlert(m.ID, kind)
	if err == nil && open != nil {
		err = h.store.ResolveAlert(open.ID, now)
	}
	if err != nil {
		log.Printf("avvisi: %v", err)
	}
}

func clock(t time.Time) string {
	local := t.In(time.Local)
	if y, mo, d := local.Date(); y == time.Now().Year() && mo == time.Now().Month() && d == time.Now().Day() {
		return local.Format("15:04")
	}
	return local.Format("15:04 del 02/01")
}
