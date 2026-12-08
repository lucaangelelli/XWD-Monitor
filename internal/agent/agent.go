// Package agent invia periodicamente il report della macchina all'hub. Non apre porte e non
// esegue comandi: legge e invia.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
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

	"xwdmonitor/internal/metrics"
	"xwdmonitor/internal/pin"
)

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

	if *once {
		return send(client, cfg, version)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("agent %s: report a %s ogni %d secondi", version, cfg.Hub, cfg.Interval)

	ticker := time.NewTicker(time.Duration(cfg.Interval) * time.Second)
	defer ticker.Stop()
	failing := false
	for {
		// Si scrive nel log solo quando cambia lo stato, per non riempirlo a ogni minuto.
		if err := send(client, cfg, version); err != nil {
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

func send(client *http.Client, cfg *Config, version string) error {
	body, err := json.Marshal(metrics.Collect(version))
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, cfg.Hub+"/api/v1/report", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("l'hub ha risposto %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}
