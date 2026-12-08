package hub

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Registrazione automatica degli agent: con il codice di registrazione dell'hub una macchina si
// registra da sola durante l'installazione e riceve il suo token, che resta solo su di lei. Chi
// conosce il codice può soltanto aggiungere macchine: non legge dati e non tocca le altre.
// Il codice sta in enroll.key nella cartella dei dati; cambiarlo non tocca le macchine registrate.

const enrollKeyFile = "enroll.key"

// enrollKey restituisce il codice di registrazione, creandolo la prima volta o se renew è vero.
func enrollKey(dir string, renew bool) (string, error) {
	path := filepath.Join(dir, enrollKeyFile)
	if !renew {
		data, err := os.ReadFile(path)
		if err == nil {
			return strings.TrimSpace(string(data)), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	key, _, err := newToken()
	if err != nil {
		return "", err
	}
	return key, os.WriteFile(path, []byte(key+"\n"), 0o600)
}

func printEnrollLine(cfg *Config, renew bool) error {
	key, err := enrollKey(cfg.DataDir, renew)
	if err != nil {
		return err
	}
	_, fp, err := loadOrCreateCert(cfg.DataDir)
	if err != nil {
		return err
	}
	if renew {
		fmt.Println("Nuovo codice di registrazione: le righe con il codice vecchio non funzionano più.")
	}
	fmt.Printf("Riga per installare l'agent su qualsiasi macchina (cambiare il nome dopo --name):\n\n")
	fmt.Printf("curl -fsSL %s | sudo sh -s -- --hub %s --fingerprint %s --key %s --name \"Nome macchina\"\n", installURL, publicURL(cfg), fp, key)
	return nil
}

// handleEnroll registra una macchina con il codice di registrazione e le dà il suo token.
// Il codice si rilegge a ogni richiesta, così un codice nuovo vale subito.
func (h *Hub) handleEnroll(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(filepath.Join(h.cfg.DataDir, enrollKeyFile))
	key := strings.TrimSpace(string(data))
	if err != nil || key == "" || subtle.ConstantTimeCompare([]byte(bearer(r)), []byte(key)) != 1 {
		http.Error(w, "codice di registrazione non valido", http.StatusUnauthorized)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "richiesta non valida", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		http.Error(w, "nome non valido (da 1 a 64 caratteri)", http.StatusBadRequest)
		return
	}
	if _, err := h.store.machine(`WHERE name = ?`, name); err == nil {
		http.Error(w, "esiste già una macchina con questo nome", http.StatusConflict)
		return
	}
	token, err := h.store.AddMachine(name)
	if err != nil {
		log.Printf("registrazione di %q: %v", name, err)
		http.Error(w, "errore interno", http.StatusInternalServerError)
		return
	}
	log.Printf("macchina %q registrata da %s", name, r.RemoteAddr)
	writeJSON(w, map[string]string{"token": token})
}
