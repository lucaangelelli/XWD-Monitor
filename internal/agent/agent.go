// Package agent invia periodicamente il report della macchina all'hub. Non apre porte e non
// esegue comandi: legge e invia.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"xwdmonitor/internal/checks"
	"xwdmonitor/internal/metrics"
	"xwdmonitor/internal/pin"
	"xwdmonitor/internal/report"
	"xwdmonitor/internal/sites"
	"xwdmonitor/internal/update"
)

// sitesEvery: le installazioni web si leggono e si inviano una volta ogni tanti report.
const sitesEvery = 5

const DefaultConfig = "/etc/xwdmonitor/agent.json"

type Config struct {
	Hub         string `json:"hub"`         // https://indirizzo:8443
	Fingerprint string `json:"fingerprint"` // impronta SHA-256 del certificato dell'hub
	Token       string `json:"token"`       // token della macchina (xwdmonitor hub add-machine)
	Interval    int    `json:"interval"`    // secondi tra un report e l'altro, predefinito 60
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{Interval: 60}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case !strings.HasPrefix(cfg.Hub, "https://"):
		return nil, fmt.Errorf("%s: \"hub\" deve essere un indirizzo https://", path)
	case cfg.Fingerprint == "":
		return nil, fmt.Errorf("%s: manca \"fingerprint\"", path)
	case cfg.Token == "":
		return nil, fmt.Errorf("%s: manca \"token\"", path)
	case cfg.Interval < 10:
		cfg.Interval = 10
	}
	cfg.Hub = strings.TrimRight(cfg.Hub, "/")
	return cfg, nil
}

func Main(args []string, version string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	path := fs.String("config", DefaultConfig, "file di configurazione dell'agent")
	once := fs.Bool("once", false, "invia un solo report ed esce")
	fs.Parse(args)

	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	client := pin.Client(cfg.Fingerprint, 20*time.Second)

	scanner := sites.NewScanner()
	var settings sites.Settings
	collector := &checks.Collector{}
	if *once {
		if err := send(client, cfg, version, collector); err != nil {
			return err
		}
		_, err := syncSites(client, cfg, scanner, version, settings)
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("agent %s: report a %s ogni %d secondi", version, cfg.Hub, cfg.Interval)

	ticker := time.NewTicker(time.Duration(cfg.Interval) * time.Second)
	defer ticker.Stop()
	failing := false
	for tick := 0; ; tick++ {
		// Si scrive nel log solo quando cambia lo stato, per non riempirlo a ogni minuto.
		err := send(client, cfg, version, collector)
		if err == nil && tick%sitesEvery == 0 {
			var set *sites.Settings
			if set, err = syncSites(client, cfg, scanner, version, settings); err == nil {
				settings = *set
			}
		}
		if err != nil {
			if !failing {
				log.Printf("invio non riuscito: %v", err)
			}
			failing = true
		} else if failing {
			log.Printf("invio di nuovo regolare")
			failing = false
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// send invia il report. Se dall'app è stato chiesto "Aggiorna ora", l'hub lo dice nella risposta
// e l'agent crea il file di richiesta: l'aggiornamento lo fa il servizio di root che lo guarda.
func send(client *http.Client, cfg *Config, version string, collector *checks.Collector) error {
	r := metrics.Collect(version)
	collector.Add(r)
	data, err := post(client, cfg, "report", r)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return err
	}
	var reply struct {
		Update bool `json:"update"`
	}
	if json.Unmarshal(data, &reply) == nil && reply.Update {
		if err := os.WriteFile(update.RequestFile(), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o644); err != nil {
			log.Printf("richiesta di aggiornamento: %v", err)
		} else {
			log.Printf("aggiornamento richiesto dall'app")
		}
	}
	return nil
}

// syncSites legge e invia le installazioni web. Se l'hub risponde con impostazioni diverse da
// quelle usate (al primo invio, o dopo una modifica dall'app) rilegge e invia di nuovo subito.
func syncSites(client *http.Client, cfg *Config, scanner *sites.Scanner, version string, used sites.Settings) (*sites.Settings, error) {
	set, err := sendSites(client, cfg, scanSites(scanner, version, used))
	if errors.Is(err, errNotFound) {
		return &used, nil // hub più vecchio della 0.6: non riceve le installazioni web
	}
	if err != nil || set.Equal(used) {
		return set, err
	}
	return sendSites(client, cfg, scanSites(scanner, version, *set))
}

// scanSites reads the web installations and the certificates served by nginx.
func scanSites(scanner *sites.Scanner, version string, set sites.Settings) *report.Sites {
	s := scanner.Scan(version, set)
	certs, errs := checks.Certs()
	s.Certs = certs
	s.Errors = append(s.Errors, errs...)
	return s
}

// sendSites invia lo stato delle installazioni web; l'hub risponde con le impostazioni scelte
// nell'app (cartella degli host, host da ignorare), che valgono dal giro successivo.
func sendSites(client *http.Client, cfg *Config, s any) (*sites.Settings, error) {
	data, err := post(client, cfg, "sites", s)
	if err != nil {
		return nil, err
	}
	var set sites.Settings
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("impostazioni dell'hub non valide: %w", err)
	}
	return &set, nil
}

func post(client *http.Client, cfg *Config, path string, v any) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.Hub+"/api/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("l'hub ha risposto %s: %s", resp.Status, strings.TrimSpace(string(trimBytes(data, 512))))
	}
	return data, nil
}

var errNotFound = errors.New("l'hub non conosce questa richiesta (versione vecchia)")

func trimBytes(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// PrintSites stampa ciò che l'agent invierebbe sulle installazioni web (per provare a mano).
func PrintSites(args []string, version string) error {
	fs := flag.NewFlagSet("sites", flag.ExitOnError)
	root := fs.String("root", "", "cartella degli host (predefinita: la cerca)")
	fs.Parse(args)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(scanSites(sites.NewScanner(), version, sites.Settings{Root: *root}))
}

// Enroll registra la macchina sull'hub con il codice di registrazione e stampa il token che
// l'hub le assegna. Lo usa install.sh per scrivere agent.json.
func Enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	hub := fs.String("hub", "", "indirizzo dell'hub (https://…)")
	fingerprint := fs.String("fingerprint", "", "impronta SHA-256 del certificato dell'hub")
	key := fs.String("key", "", "codice di registrazione dell'hub")
	name := fs.String("name", "", "nome della macchina in Heartbeat")
	fs.Parse(args)
	if !strings.HasPrefix(*hub, "https://") || *fingerprint == "" || *key == "" || strings.TrimSpace(*name) == "" {
		return fmt.Errorf("uso: xwdmonitor enroll -hub https://… -fingerprint IMPRONTA -key CODICE -name NOME")
	}
	body, err := json.Marshal(map[string]string{"name": strings.TrimSpace(*name)})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*hub, "/")+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+*key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := pin.Client(*fingerprint, 20*time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("l'hub ha risposto %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var reply struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil || reply.Token == "" {
		return fmt.Errorf("risposta dell'hub non valida")
	}
	fmt.Println(reply.Token)
	return nil
}
