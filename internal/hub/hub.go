// Package hub riceve i report degli agent, li conserva, controlla le soglie e manda gli avvisi.
// Risponde anche all'app Heartbeat. È l'unico componente che apre una porta.
package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"xwdmonitor/internal/update"
)

type Hub struct {
	cfg    *Config
	store  *Store
	notify Notifier
	apns   *apnsNotifier // nil se le push non sono configurate
	latest atomic.Value  // string: ultima versione firmata di xwdmonitor su GitHub

	checks     *checksState // stack checks (checks.go), created on first use
	checksOnce sync.Once
}

func (h *Hub) latestAgent() string {
	v, _ := h.latest.Load().(string)
	return v
}

// watchReleases legge ogni ora l'ultima release firmata, per mostrare nell'app se un agent è
// indietro. Gli agent si aggiornano da soli: qui serve solo a saperlo.
func (h *Hub) watchReleases(ctx context.Context) {
	for {
		if r, err := update.Latest(); err == nil {
			h.latest.Store(r.Version)
		} else {
			log.Printf("ultima release: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// installURL è l'installer dell'agent nell'ultima release su GitHub (vedi install.sh).
const installURL = "https://github.com/lucaangelelli/XWD-Monitor/releases/latest/download/install.sh"

const usage = `uso: xwdmonitor hub <comando> [-config file] [argomenti]

comandi:
  run                  avvia l'hub
  enroll-key [-new]    stampa la riga fissa che installa e registra l'agent su qualsiasi
                       macchina (-new cambia il codice di registrazione)
  add-machine NOME     registra una macchina e stampa la riga che installa il suo agent
  remove-machine NOME  toglie una macchina con il suo storico e i suoi avvisi
  add-user NOME        registra un utente dell'app e stampa il suo token
  machines             elenca le macchine e il loro stato
  fingerprint          stampa l'impronta del certificato dell'hub`

func Main(args []string, version string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" {
		fmt.Println(usage)
		return nil
	}
	cmd := args[0]
	fs := flag.NewFlagSet("hub "+cmd, flag.ExitOnError)
	path := fs.String("config", DefaultConfig, "file di configurazione dell'hub")
	renew := fs.Bool("new", false, "enroll-key: crea un nuovo codice di registrazione")
	fs.Parse(args[1:])
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	switch cmd {
	case "run":
		return run(cfg, version)
	case "add-machine", "add-user":
		if fs.NArg() != 1 {
			return fmt.Errorf("uso: xwdmonitor hub %s NOME", cmd)
		}
		return add(cfg, cmd, fs.Arg(0))
	case "enroll-key":
		return printEnrollLine(cfg, *renew)
	case "remove-machine":
		if fs.NArg() != 1 {
			return fmt.Errorf("uso: xwdmonitor hub %s NOME", cmd)
		}
		return removeMachine(cfg, fs.Arg(0))
	case "machines":
		return listMachines(cfg)
	case "fingerprint":
		_, fp, err := loadOrCreateCert(cfg.DataDir)
		if err == nil {
			fmt.Println(fp)
		}
		return err
	}
	return fmt.Errorf("comando sconosciuto %q\n\n%s", cmd, usage)
}

func openHub(cfg *Config) (*Hub, error) {
	store, err := openStore(filepath.Join(cfg.DataDir, "hub.db"))
	if err != nil {
		return nil, err
	}
	return &Hub{cfg: cfg, store: store, notify: logNotifier{}}, nil
}

func add(cfg *Config, cmd, name string) error {
	h, err := openHub(cfg)
	if err != nil {
		return err
	}
	defer h.store.Close()
	_, fp, err := loadOrCreateCert(cfg.DataDir)
	if err != nil {
		return err
	}
	if cmd == "add-user" {
		token, err := h.store.AddUser(name)
		if err != nil {
			return err
		}
		setup := url.Values{"hub": {publicURL(cfg)}, "fingerprint": {fp}, "token": {token}}
		fmt.Printf("Utente %q registrato. Configurazione per l'app Heartbeat (il token non si potrà rivedere):\n\n", name)
		fmt.Printf("heartbeat://setup?%s\n\nCopiare la riga sul Mac e incollarla nell'app (\"Incolla configurazione\").\n", setup.Encode())
		return nil
	}
	token, err := h.store.AddMachine(name)
	if err != nil {
		return err
	}
	fmt.Printf("Macchina %q registrata. Da incollare sulla macchina, da un utente con sudo (il token non si potrà rivedere):\n\n", name)
	fmt.Printf("curl -fsSL %s | sudo sh -s -- --hub %s --fingerprint %s --token %s\n", installURL, publicURL(cfg), fp, token)
	return nil
}

// publicURL è l'indirizzo dell'hub da dare ad agent e app: public_url della config o, se manca,
// un segnaposto da completare a mano.
func publicURL(cfg *Config) string {
	if cfg.PublicURL != "" {
		return strings.TrimRight(cfg.PublicURL, "/")
	}
	_, port, _ := net.SplitHostPort(cfg.Listen)
	return "https://INDIRIZZO-HUB:" + port
}

func removeMachine(cfg *Config, name string) error {
	h, err := openHub(cfg)
	if err != nil {
		return err
	}
	defer h.store.Close()
	m, err := h.store.DeleteMachine(name)
	if errors.Is(err, errNotFound) {
		return fmt.Errorf("nessuna macchina si chiama %q (elenco: xwdmonitor hub machines)", name)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Macchina %q tolta, con il suo storico e i suoi avvisi. Il suo token non vale più.\n", m.Name)
	return nil
}

func listMachines(cfg *Config) error {
	h, err := openHub(cfg)
	if err != nil {
		return err
	}
	defer h.store.Close()
	list, err := h.store.Machines()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNOME\tSTATO\tULTIMO REPORT")
	for i := range list {
		v, err := h.view(&list[i])
		if err != nil {
			return err
		}
		seen := "mai"
		if v.LastSeen != nil {
			seen = v.LastSeen.In(time.Local).Format("02/01/2006 15:04:05")
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", v.ID, v.Name, v.Status, seen)
		for _, a := range v.Alerts {
			fmt.Fprintf(tw, "\t  %s\t%s\t\n", a.Level, a.Message)
		}
	}
	return tw.Flush()
}

func run(cfg *Config, version string) error {
	cert, fp, err := loadOrCreateCert(cfg.DataDir)
	if err != nil {
		return err
	}
	h, err := openHub(cfg)
	if err != nil {
		return err
	}
	defer h.store.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.APNs.KeyFile != "" {
		if h.apns, err = newAPNs(cfg.APNs, h.store); err != nil {
			return err
		}
		h.notify = multiNotifier{logNotifier{}, h.apns}
		go h.apns.run(ctx)
	} else {
		log.Printf("push non configurate: gli avvisi vanno solo nel log")
	}
	go h.watch(ctx)
	go h.watchReleases(ctx)
	go h.watchURLs(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           h.routes(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(quietWriter{}, "", log.LstdFlags),
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	log.Printf("hub %s in ascolto su %s, impronta del certificato %s", version, cfg.Listen, fp)
	if err := srv.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	log.Printf("hub fermato")
	return nil
}

// quietWriter scarta gli errori di handshake TLS: su una porta aperta a internet arrivano di
// continuo dagli scanner e non dicono niente.
type quietWriter struct{}

func (quietWriter) Write(p []byte) (int, error) {
	if !bytes.Contains(p, []byte("TLS handshake error")) {
		os.Stderr.Write(p)
	}
	return len(p), nil
}

// watch controlla le macchine mute ogni 30 secondi, manda il ping di controllo esterno ogni
// minuto e pulisce lo storico vecchio ogni ora.
func (h *Hub) watch(ctx context.Context) {
	silent := time.NewTicker(30 * time.Second)
	ping := time.NewTicker(time.Minute)
	purge := time.NewTicker(time.Hour)
	defer silent.Stop()
	defer ping.Stop()
	defer purge.Stop()
	h.pingHealthcheck()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-silent.C:
			h.checkSilent(now.UTC())
		case <-ping.C:
			h.pingHealthcheck()
		case now := <-purge.C:
			if err := h.store.Purge(now.AddDate(0, 0, -h.cfg.RetentionDays)); err != nil {
				log.Printf("pulizia storico: %v", err)
			}
		}
	}
}

var healthClient = &http.Client{Timeout: 10 * time.Second}

// pingHealthcheck avvisa il controllo esterno che l'hub è vivo: se i ping smettono, è
// Healthchecks.io a mandare l'avviso.
func (h *Hub) pingHealthcheck() {
	if h.cfg.HealthcheckURL == "" {
		return
	}
	resp, err := healthClient.Get(h.cfg.HealthcheckURL)
	if err != nil {
		log.Printf("controllo esterno: %v", err)
		return
	}
	resp.Body.Close()
}
