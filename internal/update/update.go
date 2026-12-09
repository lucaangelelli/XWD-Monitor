// Package update aggiorna xwdmonitor dall'ultima release di GitHub. Ogni release ha un
// release.json (versione e impronte dei binari) firmato con ed25519: la chiave privata sta solo
// sul Mac che pubblica, quella pubblica è qui. Un binario si installa solo se la firma del
// release.json è giusta e la sua impronta è quella scritta lì dentro.
//
// "xwdmonitor update" gira come root da un timer di sistema (ogni ora) o subito, quando l'agent
// crea il file di richiesta (tasto "Aggiorna ora" nell'app). L'agent resta senza privilegi.
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"xwdmonitor/internal/checks"
)

const (
	publicKey = "toBMkyOVlpIgYyxIEY8j28WnFI9gQfCrybAE2xRUmQs="
	repo      = "https://github.com/lucaangelelli/XWD-Monitor/releases"
	binary    = "/usr/local/bin/xwdmonitor"
	maxBinary = 64 << 20
)

// Release è il contenuto di release.json.
type Release struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"` // nome del file → SHA-256
}

var client = &http.Client{Timeout: 2 * time.Minute}

func download(url string, limit int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("%s: file troppo grande", url)
	}
	return data, err
}

// Latest legge e verifica il release.json dell'ultima release.
func Latest() (*Release, error) {
	data, err := download(repo+"/latest/download/release.json", 64<<10)
	if err != nil {
		return nil, err
	}
	sig, err := download(repo+"/latest/download/release.json.sig", 1024)
	if err != nil {
		return nil, err
	}
	key, _ := base64.StdEncoding.DecodeString(publicKey)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), data, raw) {
		return nil, errors.New("firma di release.json non valida")
	}
	var r Release
	if err := json.Unmarshal(data, &r); err != nil || r.Version == "" {
		return nil, errors.New("release.json non valido")
	}
	return &r, nil
}

// Newer dice se la versione a (es. "0.7.1") è più recente di b. "dev" non è mai più recente.
func Newer(a, b string) bool {
	pa, pb := parse(a), parse(b)
	if pa == nil {
		return false
	}
	if pb == nil {
		return true
	}
	for i := range 3 {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parse(v string) []int {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return nil
	}
	n := make([]int, 3)
	for i, p := range parts {
		var err error
		if n[i], err = strconv.Atoi(p); err != nil {
			return nil
		}
	}
	return n
}

// RequestFile è il file che l'agent crea per chiedere un aggiornamento subito: un'unità path di
// systemd (Linux) o WatchPaths di launchd (macOS) lancia "xwdmonitor update".
func RequestFile() string {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/xwdmonitor/update"
	}
	return "/run/xwdmonitor/update"
}

// Main è il comando "xwdmonitor update [-force]".
func Main(args []string, version string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	force := fs.Bool("force", false, "reinstalla anche se la versione è la stessa")
	fs.Parse(args)
	if os.Geteuid() != 0 {
		return errors.New("update va lanciato come root (sudo)")
	}
	// La richiesta dell'app vale una volta sola, comunque vada.
	os.Remove(RequestFile())
	// Runs as root every hour anyway: refresh the certificate files summary the agent cannot read itself.
	if err := checks.WriteCertFiles(); err != nil {
		log.Printf("certificate files: %v", err)
	}

	r, err := Latest()
	if err != nil {
		return err
	}
	if !*force && !Newer(r.Version, version) {
		fmt.Printf("xwdmonitor %s è già l'ultima versione\n", version)
		return nil
	}
	name := "xwdmonitor-" + runtime.GOOS + "-" + runtime.GOARCH
	want, ok := r.Files[name]
	if !ok {
		return fmt.Errorf("la release %s non ha %s", r.Version, name)
	}
	data, err := download(repo+"/download/v"+r.Version+"/"+name, maxBinary)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return fmt.Errorf("%s: impronta diversa da release.json", name)
	}

	// Il file nuovo si scrive accanto al vecchio e lo sostituisce in un colpo solo.
	tmp := filepath.Join(filepath.Dir(binary), ".xwdmonitor.new")
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, binary); err != nil {
		os.Remove(tmp)
		return err
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		exec.Command("restorecon", binary).Run() // contesto SELinux giusto su Rocky
	}
	log.Printf("xwdmonitor aggiornato da %s a %s", version, r.Version)
	return restart()
}

// restart riavvia i servizi con il binario nuovo: sulla macchina dell'hub prima l'hub, perché
// l'agent nuovo può usare API che l'hub vecchio non ha.
func restart() error {
	if runtime.GOOS == "darwin" {
		return exec.Command("launchctl", "kickstart", "-k", "system/it.xwebdesign.xwdmonitor.agent").Run()
	}
	if exec.Command("systemctl", "is-active", "--quiet", "xwdmonitor-hub").Run() == nil {
		if err := exec.Command("systemctl", "restart", "xwdmonitor-hub").Run(); err != nil {
			return err
		}
		time.Sleep(2 * time.Second)
	}
	return exec.Command("systemctl", "restart", "xwdmonitor-agent").Run()
}

// Sign firma un file con la chiave privata della variabile XWDMONITOR_SIGN_KEY (seme ed25519 in
// base64) e scrive FILE.sig. Lo usa release.sh sul Mac.
func Sign(args []string) error {
	if len(args) != 1 {
		return errors.New("uso: XWDMONITOR_SIGN_KEY=… xwdmonitor sign FILE")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("XWDMONITOR_SIGN_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("XWDMONITOR_SIGN_KEY mancante o non valida")
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), mustDecode(publicKey)) {
		return errors.New("la chiave non corrisponde alla chiave pubblica di xwdmonitor")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, data))
	return os.WriteFile(args[0]+".sig", []byte(sig+"\n"), 0o644)
}

func mustDecode(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}
