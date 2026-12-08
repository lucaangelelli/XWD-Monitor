package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const DefaultConfig = "/etc/xwdmonitor/hub.json"

type Config struct {
	Listen         string     `json:"listen"`          // indirizzo e porta, predefinito ":8443"
	PublicURL      string     `json:"public_url"`      // indirizzo con cui agent e app raggiungono l'hub
	DataDir        string     `json:"data_dir"`        // database e certificato
	SilentAfter    int        `json:"silent_after"`    // secondi senza report prima di "macchina muta"
	RetentionDays  int        `json:"retention_days"`  // giorni di report dettagliati
	HealthcheckURL string     `json:"healthcheck_url"` // ping ogni minuto (Healthchecks.io), facoltativo
	Thresholds     Thresholds `json:"thresholds"`
	APNs           APNs       `json:"apns"`
}

// APNs sono i dati per le notifiche push all'app Heartbeat. Senza KeyFile le push sono spente
// e gli avvisi finiscono solo nel log.
type APNs struct {
	KeyFile string `json:"key_file"` // AuthKey_XXXXXXXXXX.p8 scaricata da developer.apple.com
	KeyID   string `json:"key_id"`
	TeamID  string `json:"team_id"`
	Topic   string `json:"topic"` // bundle id dell'app
}

type Thresholds struct {
	DiskWarning      float64 `json:"disk_warning"`      // % usata
	DiskCritical     float64 `json:"disk_critical"`     // % usata
	Memory           float64 `json:"memory"`            // % usata, per SustainedMinutes
	LoadPerCore      float64 `json:"load_per_core"`     // carico / core, per SustainedMinutes
	SustainedMinutes int     `json:"sustained_minutes"` // durata per memoria e carico
}

func defaultConfig() *Config {
	return &Config{
		Listen:        ":8443",
		DataDir:       "/var/lib/xwdmonitor",
		SilentAfter:   300,
		RetentionDays: 30,
		Thresholds: Thresholds{
			DiskWarning:      80,
			DiskCritical:     90,
			Memory:           90,
			LoadPerCore:      2,
			SustainedMinutes: 10,
		},
		APNs: APNs{
			TeamID: "ZTB4647495",
			Topic:  "it.xwebdesign.Heartbeat",
		},
	}
}

// loadConfig parte dai valori predefiniti e applica quelli del file, se c'è.
func loadConfig(path string) (*Config, error) {
	cfg := defaultConfig()
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.SilentAfter < 60 {
		cfg.SilentAfter = 60
	}
	if cfg.RetentionDays < 1 {
		cfg.RetentionDays = 1
	}
	return cfg, nil
}
