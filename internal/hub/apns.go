package hub

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// apnsNotifier manda le push all'app Heartbeat con una chiave APNs (.p8), senza librerie
// esterne: token JWT ES256 firmato qui e richieste HTTP/2 ai server Apple.
type apnsNotifier struct {
	cfg    APNs
	key    *ecdsa.PrivateKey
	store  *Store
	client *http.Client
	queue  chan Event

	mu       sync.Mutex
	jwt      string
	jwtIssue time.Time
}

func newAPNs(cfg APNs, store *Store) (*apnsNotifier, error) {
	data, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("chiave APNs: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("chiave APNs: %s non è un file .p8", cfg.KeyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("chiave APNs: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("chiave APNs: non è una chiave EC")
	}
	if cfg.KeyID == "" || cfg.TeamID == "" || cfg.Topic == "" {
		return nil, fmt.Errorf("chiave APNs: servono key_id, team_id e topic")
	}
	return &apnsNotifier{
		cfg:    cfg,
		key:    key,
		store:  store,
		client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}},
		queue:  make(chan Event, 100),
	}, nil
}

// Notify mette l'evento in coda: l'invio avviene in run, così una rete lenta verso Apple non
// rallenta la ricezione dei report.
func (a *apnsNotifier) Notify(e Event) {
	select {
	case a.queue <- e:
	default:
		log.Printf("push: coda piena, avviso perso: %s %s", e.Machine, e.Message)
	}
}

func (a *apnsNotifier) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-a.queue:
			devices, err := a.store.Devices()
			if err != nil {
				log.Printf("push: %v", err)
				continue
			}
			for _, d := range devices {
				a.send(d, e)
			}
		}
	}
}

// token restituisce il JWT per APNs, rinnovato ogni 50 minuti (Apple lo accetta per un'ora).
func (a *apnsNotifier) token() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.jwt != "" && time.Since(a.jwtIssue) < 50*time.Minute {
		return a.jwt, nil
	}
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.cfg.KeyID})
	now := time.Now()
	claims, _ := json.Marshal(map[string]any{"iss": a.cfg.TeamID, "iat": now.Unix()})
	unsigned := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt = unsigned + "." + enc.EncodeToString(sig)
	a.jwtIssue = now
	return a.jwt, nil
}

type apsAlert struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Body     string `json:"body"`
}

type aps struct {
	Alert             apsAlert `json:"alert"`
	Sound             string   `json:"sound,omitempty"`
	ThreadID          string   `json:"thread-id"`
	InterruptionLevel string   `json:"interruption-level"`
}

// payload: un avviso critico è "time-sensitive" (passa anche con Full Immersion attiva),
// uno di attenzione è normale, una risoluzione arriva senza suono.
func payload(e Event) ([]byte, error) {
	p := aps{
		Alert:             apsAlert{Title: e.Machine, Body: e.Message},
		Sound:             "default",
		ThreadID:          "machine-" + strconv.FormatInt(e.MachineID, 10),
		InterruptionLevel: "active",
	}
	switch {
	case e.Resolved:
		p.Alert.Subtitle = "Risolto"
		p.Sound = ""
	case e.Level == Critical:
		p.Alert.Subtitle = "Critico"
		p.InterruptionLevel = "time-sensitive"
	default:
		p.Alert.Subtitle = "Attenzione"
	}
	return json.Marshal(map[string]any{"aps": p, "machine_id": e.MachineID})
}

func (a *apnsNotifier) send(d Device, e Event) {
	body, err := payload(e)
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	host := "https://api.push.apple.com"
	if d.Environment == "sandbox" {
		host = "https://api.sandbox.push.apple.com"
	}
	jwt, err := a.token()
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	req, err := http.NewRequest(http.MethodPost, host+"/3/device/"+d.Token, bytes.NewReader(body))
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	// La risoluzione sostituisce sull'iPhone la notifica dello stesso problema.
	collapse := sha256.Sum256([]byte(strconv.FormatInt(e.MachineID, 10) + "/" + e.Kind))
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-topic", a.cfg.Topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10))
	req.Header.Set("apns-collapse-id", hex.EncodeToString(collapse[:16]))
	resp, err := a.client.Do(req)
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return
	}
	var reply struct {
		Reason string `json:"reason"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	json.Unmarshal(data, &reply)
	switch reply.Reason {
	case "BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic":
		// L'app è stata cancellata o il token non vale più: il dispositivo si toglie.
		log.Printf("push: dispositivo %s… tolto (%s)", d.Token[:min(8, len(d.Token))], reply.Reason)
		if err := a.store.DeleteDevice(d.Token); err != nil {
			log.Printf("push: %v", err)
		}
	default:
		log.Printf("push: APNs ha risposto %s %s", resp.Status, reply.Reason)
	}
}

// multiNotifier manda lo stesso evento a più notificatori.
type multiNotifier []Notifier

func (m multiNotifier) Notify(e Event) {
	for _, n := range m {
		n.Notify(e)
	}
}
