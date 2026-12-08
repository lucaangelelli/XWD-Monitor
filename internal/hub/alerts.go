package hub

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"xwdmonitor/internal/report"
)

type Level string

const (
	Warning  Level = "warning"
	Critical Level = "critical"
)

// Tipi di avviso. Quelli dei dischi sono "disk:" seguito dal punto di montaggio.
const (
	kindSilent = "silent"
	kindMemory = "memory"
	kindLoad   = "load"
	kindDisk   = "disk:"
)

// Event è ciò che arriva al notificatore: un problema nuovo, cambiato di livello o risolto.
type Event struct {
	MachineID int64
	Machine   string
	Kind      string
	Level     Level
	Message   string
	Resolved  bool
	Time      time.Time
}

// Notifier manda gli avvisi: nel log e, se configurate, come push APNs all'app.
type Notifier interface {
	Notify(Event)
}

type logNotifier struct{}

func (logNotifier) Notify(e Event) {
	if e.Resolved {
		log.Printf("RISOLTO  %s: %s", e.Machine, e.Message)
		return
	}
	label := "ATTENZIONE"
	if e.Level == Critical {
		label = "CRITICO"
	}
	log.Printf("%s %s: %s", label, e.Machine, e.Message)
}

// setAlert apre un avviso o ne cambia il livello. Si notifica solo l'apertura e il cambio di
// livello: se cambia solo il testo (il disco passa dal 91% al 92%) si aggiorna in silenzio.
func (h *Hub) setAlert(m *Machine, kind string, level Level, message string, now time.Time) {
	open, err := h.store.OpenAlert(m.ID, kind)
	if err != nil {
		log.Printf("avvisi: %v", err)
		return
	}
	switch {
	case open == nil:
		err = h.store.InsertAlert(m.ID, kind, level, message, now)
		if err == nil {
			h.notify.Notify(Event{MachineID: m.ID, Machine: m.Name, Kind: kind, Level: level, Message: message, Time: now})
		}
	case open.Level != level:
		err = h.store.UpdateAlert(open.ID, level, message)
		if err == nil {
			h.notify.Notify(Event{MachineID: m.ID, Machine: m.Name, Kind: kind, Level: level, Message: message, Time: now})
		}
	case open.Message != message:
		err = h.store.UpdateAlert(open.ID, level, message)
	}
	if err != nil {
		log.Printf("avvisi: %v", err)
	}
}

// clearAlert chiude l'avviso aperto di quel tipo, se c'è, e notifica la risoluzione con lo stato
// attuale (status): l'avviso nello storico tiene il testo del problema.
func (h *Hub) clearAlert(m *Machine, kind, status string, now time.Time) {
	open, err := h.store.OpenAlert(m.ID, kind)
	if err != nil || open == nil {
		if err != nil {
			log.Printf("avvisi: %v", err)
		}
		return
	}
	if err := h.store.ResolveAlert(open.ID, now); err != nil {
		log.Printf("avvisi: %v", err)
		return
	}
	h.notify.Notify(Event{MachineID: m.ID, Machine: m.Name, Kind: kind, Level: open.Level, Message: status, Resolved: true, Time: now})
}

// evaluate confronta il report appena arrivato con le soglie.
func (h *Hub) evaluate(m *Machine, r *report.Report, now time.Time) {
	t := h.cfg.Thresholds
	h.clearAlert(m, kindSilent, "La macchina ha ripreso a inviare i report", now)

	// Dischi. Solo il disco principale (/) diventa critico: se si riempie si fermano database e
	// servizi. Le altre partizioni (/boot, EFI, volumi) arrivano al massimo ad "attenzione".
	seen := map[string]bool{}
	for _, d := range r.Disks {
		kind := kindDisk + d.Mount
		seen[kind] = true
		pct := d.UsedPercent()
		name := diskName(d.Mount)
		msg := fmt.Sprintf("%s al %.0f%% (liberi %s)", name, pct, bytesText(d.Free))
		switch {
		case pct >= t.DiskCritical && d.Mount == "/":
			h.setAlert(m, kind, Critical, msg, now)
		case pct >= t.DiskWarning:
			h.setAlert(m, kind, Warning, msg, now)
		default:
			h.clearAlert(m, kind, fmt.Sprintf("%s di nuovo al %.0f%% (liberi %s)", name, pct, bytesText(d.Free)), now)
		}
	}
	// Dischi che non compaiono più nel report (smontati): i loro avvisi si chiudono.
	if open, err := h.store.OpenAlerts(m.ID); err == nil {
		for _, a := range open {
			if mount, ok := strings.CutPrefix(a.Kind, kindDisk); ok && !seen[a.Kind] {
				h.clearAlert(m, a.Kind, diskName(mount)+" non più presente", now)
			}
		}
	}

	// Memoria e carico: avviso solo se la soglia è superata in tutti i report degli ultimi
	// SustainedMinutes minuti; si chiude appena il valore attuale torna sotto.
	window := h.window(m.ID, now)
	memHigh := r.Memory.UsedPercent() >= t.Memory
	loadHigh := r.CPU.Cores > 0 && r.CPU.Load1 >= t.LoadPerCore*float64(r.CPU.Cores)
	enough := len(window) >= h.minReports()
	for _, w := range window {
		memHigh = memHigh && w.Memory.UsedPercent() >= t.Memory
		loadHigh = loadHigh && w.CPU.Cores > 0 && w.CPU.Load1 >= t.LoadPerCore*float64(w.CPU.Cores)
	}
	switch {
	case memHigh && enough:
		h.setAlert(m, kindMemory, Warning, fmt.Sprintf("Memoria usata oltre il %.0f%% da %d minuti", t.Memory, t.SustainedMinutes), now)
	case r.Memory.UsedPercent() < t.Memory:
		h.clearAlert(m, kindMemory, fmt.Sprintf("Memoria usata di nuovo al %.0f%%", r.Memory.UsedPercent()), now)
	}
	switch {
	case loadHigh && enough:
		h.setAlert(m, kindLoad, Warning, fmt.Sprintf("Carico %.1f su %d core da %d minuti", r.CPU.Load1, r.CPU.Cores, t.SustainedMinutes), now)
	case r.CPU.Load1 < t.LoadPerCore*float64(r.CPU.Cores):
		h.clearAlert(m, kindLoad, fmt.Sprintf("Carico di nuovo a %.1f su %d core", r.CPU.Load1, r.CPU.Cores), now)
	}
}

// window restituisce i report degli ultimi SustainedMinutes minuti.
func (h *Hub) window(machineID int64, now time.Time) []report.Report {
	since := now.Add(-time.Duration(h.cfg.Thresholds.SustainedMinutes) * time.Minute)
	rows, err := h.store.Reports(machineID, since)
	if err != nil {
		log.Printf("storico: %v", err)
		return nil
	}
	list := make([]report.Report, 0, len(rows))
	for _, data := range rows {
		var r report.Report
		if json.Unmarshal(data, &r) == nil {
			list = append(list, r)
		}
	}
	return list
}

// minReports è il numero di report che serve per dire "da N minuti" (agent ogni 60 s,
// con un po' di tolleranza per qualche report perso).
func (h *Hub) minReports() int {
	return max(2, h.cfg.Thresholds.SustainedMinutes*8/10)
}

// checkSilent apre l'avviso "macchina muta" per le macchine che tacciono da SilentAfter secondi.
func (h *Hub) checkSilent(now time.Time) {
	list, err := h.store.SilentMachines(now.Add(-time.Duration(h.cfg.SilentAfter) * time.Second))
	if err != nil {
		log.Printf("macchine mute: %v", err)
		return
	}
	for i := range list {
		m := &list[i]
		msg := "Nessun report: la macchina non si è mai fatta sentire"
		if m.LastSeen != nil {
			msg = "Nessun report dalle " + m.LastSeen.In(time.Local).Format("15:04 del 02/01/2006")
		}
		h.setAlert(m, kindSilent, Critical, msg, now)
	}
}

// diskName dà un nome comprensibile al punto di montaggio, per avvisi e notifiche.
func diskName(mount string) string {
	switch {
	case mount == "/":
		return "Disco principale (/)"
	case mount == "/boot":
		return "Partizione di avvio (/boot)"
	case mount == "/boot/efi":
		return "Partizione EFI (/boot/efi)"
	case strings.HasPrefix(mount, "/Volumes/"):
		return "Volume " + strings.TrimPrefix(mount, "/Volumes/")
	}
	return "Partizione " + mount
}

func bytesText(b uint64) string {
	const mb, gb = 1 << 20, 1 << 30
	switch {
	case b >= 10*gb:
		return fmt.Sprintf("%.0f GB", float64(b)/gb)
	case b >= gb:
		return fmt.Sprintf("%.1f GB", float64(b)/gb)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/mb)
}
