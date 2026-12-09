package hub

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"xwdmonitor/internal/report"
	"xwdmonitor/internal/update"
)

const maxReportSize = 1 << 20

func (h *Hub) routes() http.Handler {
	mux := http.NewServeMux()
	// Agent
	mux.HandleFunc("POST /api/v1/report", h.handleReport)
	mux.HandleFunc("POST /api/v1/enroll", h.handleEnroll)
	mux.HandleFunc("POST /api/v1/sites", h.handleSites)
	// App
	mux.HandleFunc("GET /api/v1/machines", h.user(h.handleMachines))
	mux.HandleFunc("GET /api/v1/machines/{id}", h.user(h.handleMachine))
	mux.HandleFunc("GET /api/v1/machines/{id}/reports", h.user(h.handleReports))
	mux.HandleFunc("GET /api/v1/machines/{id}/sites", h.user(h.handleMachineSites))
	mux.HandleFunc("POST /api/v1/machines/{id}/update", h.user(h.handleRequestUpdate))
	mux.HandleFunc("GET /api/v1/alerts", h.user(h.handleAlerts))
	mux.HandleFunc("GET /api/v1/settings", h.user(h.handleGeneralSettings))
	mux.HandleFunc("PUT /api/v1/settings", h.handleSetSetting)
	mux.HandleFunc("POST /api/v1/devices", h.handleDevice)
	mux.HandleFunc("DELETE /api/v1/devices/{token}", h.user(h.handleDeleteDevice))
	return mux
}

func bearer(r *http.Request) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(token)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("risposta: %v", err)
	}
}

func (h *Hub) handleReport(w http.ResponseWriter, r *http.Request) {
	m, err := h.store.MachineByToken(bearer(r))
	if errors.Is(err, errNotFound) {
		http.Error(w, "token non valido", http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Printf("report: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	var rep report.Report
	if err := json.NewDecoder(io.LimitReader(r.Body, maxReportSize)).Decode(&rep); err != nil {
		http.Error(w, "report non valido", http.StatusBadRequest)
		return
	}
	// Si salva il report ricodificato (solo i campi conosciuti) e con l'ora dell'hub, così un
	// orologio sbagliato sulla macchina non confonde lo storico.
	now := time.Now().UTC()
	data, _ := json.Marshal(rep)
	if err := h.store.SaveReport(m.ID, now, data); err != nil {
		log.Printf("report di %s: %v", m.Name, err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	// "Aggiorna ora": si dice all'agent nella risposta, solo dalla 0.7 (le versioni prima
	// considerano un errore qualsiasi risposta diversa da 204).
	if m.UpdateRequested && !update.Newer("0.7.0", rep.Agent) {
		if err := h.store.SetUpdateRequested(m.ID, false); err != nil {
			log.Printf("aggiornamento di %s: %v", m.Name, err)
		}
		log.Printf("aggiornamento chiesto all'agent di %s (%s)", m.Name, rep.Agent)
		writeJSON(w, map[string]bool{"update": true})
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
	h.evaluate(m, &rep, now)
	h.evaluateChecks(m, &rep, now)
}

// handleRequestUpdate segna la richiesta "Aggiorna ora": parte al prossimo report (entro un minuto).
func (h *Hub) handleRequestUpdate(w http.ResponseWriter, r *http.Request) {
	m := h.machineFromPath(w, r)
	if m == nil {
		return
	}
	if err := h.store.SetUpdateRequested(m.ID, true); err != nil {
		log.Printf("aggiornamento: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// user lascia passare solo le richieste con il token di un utente dell'app.
func (h *Hub) user(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := h.store.UserByToken(bearer(r)); err != nil {
			if !errors.Is(err, errNotFound) {
				log.Printf("utente: %v", err)
			}
			http.Error(w, "token non valido", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

type alertView struct {
	ID       int64      `json:"id"`
	Machine  string     `json:"machine"`
	Kind     string     `json:"kind"`
	Level    Level      `json:"level"`
	Message  string     `json:"message"`
	Started  time.Time  `json:"started"`
	Resolved *time.Time `json:"resolved,omitempty"`
}

type machineView struct {
	ID       int64            `json:"id"`
	Name     string           `json:"name"`
	Status   string           `json:"status"` // ok, warning, critical
	LastSeen *time.Time       `json:"last_seen,omitempty"`
	Alerts   []alertView      `json:"alerts"`
	Report   *json.RawMessage `json:"report,omitempty"`
	// Aggiornamento dell'agent: ultima versione firmata su GitHub e richiesta in attesa.
	LatestAgent     string `json:"latest_agent,omitempty"`
	UpdateRequested bool   `json:"update_requested"`
	// Since 0.8: services, volumes and certificates with what is watched.
	Checks *checksView `json:"checks,omitempty"`
}

func viewAlerts(list []Alert) []alertView {
	views := make([]alertView, 0, len(list))
	for _, a := range list {
		views = append(views, alertView{a.ID, a.Machine, a.Kind, a.Level, a.Message, a.Started, a.Resolved})
	}
	return views
}

func (h *Hub) view(m *Machine) (machineView, error) {
	alerts, err := h.store.OpenAlerts(m.ID)
	if err != nil {
		return machineView{}, err
	}
	v := machineView{ID: m.ID, Name: m.Name, Status: "ok", LastSeen: m.LastSeen, Alerts: viewAlerts(alerts),
		LatestAgent: h.latestAgent(), UpdateRequested: m.UpdateRequested}
	for _, a := range alerts {
		if a.Level == Critical {
			v.Status = "critical"
		} else if v.Status == "ok" {
			v.Status = "warning"
		}
	}
	var rep *report.Report
	if m.LastReport != nil {
		raw := json.RawMessage(m.LastReport)
		v.Report = &raw
		var r report.Report
		if json.Unmarshal(m.LastReport, &r) == nil {
			rep = &r
		}
	}
	v.Checks = h.checksFor(m, rep)
	return v, nil
}

func (h *Hub) handleMachines(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.Machines()
	if err != nil {
		log.Printf("macchine: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	views := make([]machineView, 0, len(list))
	for i := range list {
		v, err := h.view(&list[i])
		if err != nil {
			log.Printf("macchine: %v", err)
			http.Error(w, "errore interno", http.StatusInternalServerError)
			return
		}
		views = append(views, v)
	}
	writeJSON(w, views)
}

func (h *Hub) machineFromPath(w http.ResponseWriter, r *http.Request) *Machine {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil
	}
	m, err := h.store.Machine(id)
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return nil
	}
	if err != nil {
		log.Printf("macchina: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return nil
	}
	return m
}

func (h *Hub) handleMachine(w http.ResponseWriter, r *http.Request) {
	m := h.machineFromPath(w, r)
	if m == nil {
		return
	}
	v, err := h.view(m)
	if err != nil {
		log.Printf("macchina: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	writeJSON(w, v)
}

// handleReports restituisce lo storico di una macchina. ?since= in RFC 3339, predefinito
// le ultime 24 ore.
func (h *Hub) handleReports(w http.ResponseWriter, r *http.Request) {
	m := h.machineFromPath(w, r)
	if m == nil {
		return
	}
	since := time.Now().Add(-24 * time.Hour)
	if s := r.URL.Query().Get("since"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			http.Error(w, "since non valido (RFC 3339)", http.StatusBadRequest)
			return
		}
		since = t
	}
	rows, err := h.store.Reports(m.ID, since)
	if err != nil {
		log.Printf("storico: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	list := make([]json.RawMessage, 0, len(rows))
	for _, data := range rows {
		list = append(list, data)
	}
	writeJSON(w, list)
}

// handleAlerts restituisce gli avvisi aperti; con ?days=N anche quelli chiusi negli ultimi N giorni.
func (h *Hub) handleAlerts(w http.ResponseWriter, r *http.Request) {
	var list []Alert
	var err error
	if d, _ := strconv.Atoi(r.URL.Query().Get("days")); d > 0 {
		list, err = h.store.RecentAlerts(time.Now().AddDate(0, 0, -d))
	} else {
		list, err = h.store.OpenAlerts(0)
	}
	if err != nil {
		log.Printf("avvisi: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	writeJSON(w, viewAlerts(list))
}

type deviceRequest struct {
	Token       string `json:"token"`
	Environment string `json:"environment"` // sandbox o production
	Test        bool   `json:"test"`        // manda subito una notifica di prova
}

// handleDevice registra l'iPhone che deve ricevere le push (l'app lo chiama a ogni avvio).
func (h *Hub) handleDevice(w http.ResponseWriter, r *http.Request) {
	userID, name, err := h.store.UserByToken(bearer(r))
	if err != nil {
		http.Error(w, "token non valido", http.StatusUnauthorized)
		return
	}
	var req deviceRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || !validDeviceToken(req.Token) ||
		(req.Environment != "sandbox" && req.Environment != "production") {
		http.Error(w, "dispositivo non valido", http.StatusBadRequest)
		return
	}
	if err := h.store.SaveDevice(userID, req.Token, req.Environment); err != nil {
		log.Printf("dispositivo: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	if h.apns == nil {
		http.Error(w, "push non configurate sull'hub", http.StatusServiceUnavailable)
		return
	}
	if req.Test {
		h.apns.send(Device{Token: req.Token, Environment: req.Environment},
			Event{Machine: "Heartbeat", Kind: "test", Message: "Notifica di prova per " + name + ": le push funzionano.", Level: Warning})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	if err := h.store.DeleteDevice(r.PathValue("token")); err != nil {
		log.Printf("dispositivo: %v", err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// validDeviceToken: il token APNs è esadecimale (oggi 64 caratteri, Apple dice di non contarci).
func validDeviceToken(t string) bool {
	if len(t) < 32 || len(t) > 200 {
		return false
	}
	for _, c := range t {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
