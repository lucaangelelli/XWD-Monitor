// Package report definisce il report che l'agent invia all'hub ogni minuto.
// Lo stesso JSON arriva all'app Heartbeat tramite le API dell'hub.
package report

import "time"

type Report struct {
	Agent  string    `json:"agent"` // versione di xwdmonitor che ha prodotto il report
	Time   time.Time `json:"time"`
	Host   Host      `json:"host"`
	CPU    CPU       `json:"cpu"`
	Memory Memory    `json:"memory"`
	Disks  []Disk    `json:"disks"`
	// Since 0.8: stack services and network volumes (checks.go).
	Services []Service `json:"services,omitempty"`
	Volumes  []Volume  `json:"volumes,omitempty"`
	Errors   []string  `json:"errors,omitempty"` // metriche che non è stato possibile leggere
}

type Host struct {
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`       // linux, darwin
	Platform string    `json:"platform"` // "Rocky Linux 9.9", "macOS 15.2"
	Kernel   string    `json:"kernel"`
	Arch     string    `json:"arch"`
	BootTime time.Time `json:"boot_time"`
}

type CPU struct {
	Cores  int     `json:"cores"`
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
}

// Memory è in byte. Available è la memoria utilizzabile senza andare in swap.
type Memory struct {
	Total     uint64 `json:"total"`
	Available uint64 `json:"available"`
	SwapTotal uint64 `json:"swap_total"`
	SwapUsed  uint64 `json:"swap_used"`
}

// Disk è in byte. Free è lo spazio utilizzabile (senza i blocchi riservati a root),
// quindi Used+Free può essere minore di Total, come in df.
type Disk struct {
	Mount  string `json:"mount"`
	Device string `json:"device"`
	FSType string `json:"fstype"`
	Total  uint64 `json:"total"`
	Used   uint64 `json:"used"`
	Free   uint64 `json:"free"`
}

// UsedPercent è la percentuale usata calcolata come df.
func (d Disk) UsedPercent() float64 {
	if d.Used+d.Free == 0 {
		return 0
	}
	return float64(d.Used) * 100 / float64(d.Used+d.Free)
}

func (m Memory) UsedPercent() float64 {
	if m.Total == 0 || m.Available > m.Total {
		return 0
	}
	return float64(m.Total-m.Available) * 100 / float64(m.Total)
}
