package hub

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xwdmonitor/internal/report"
)

type recorder struct{ events []Event }

func (r *recorder) Notify(e Event) { r.events = append(r.events, e) }

func testHub(t *testing.T) (*Hub, *Machine, *recorder) {
	t.Helper()
	store, err := openStore(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.AddMachine("test"); err != nil {
		t.Fatal(err)
	}
	list, err := store.Machines()
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	return &Hub{cfg: defaultConfig(), store: store, notify: rec}, &list[0], rec
}

func openKinds(t *testing.T, h *Hub, m *Machine) map[string]Level {
	t.Helper()
	open, err := h.store.OpenAlerts(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]Level{}
	for _, a := range open {
		kinds[a.Kind] = a.Level
	}
	return kinds
}

func TestServicesAndVolumes(t *testing.T) {
	h, m, rec := testHub(t)
	now := time.Now().UTC()
	rep := func(nginx bool, mounted bool, node bool) *report.Report {
		r := &report.Report{Agent: "0.8.0",
			Services: []report.Service{{Name: "nginx", Running: nginx, State: "failed", Expected: true}},
			Volumes:  []report.Volume{{Mount: "/as3", Declared: true, Mounted: mounted, Responding: mounted}},
		}
		if node {
			r.Services = append(r.Services, report.Service{Name: "node", Running: true})
		}
		return r
	}

	h.evaluateChecks(m, rep(true, true, true), now) // node learned
	h.evaluateChecks(m, rep(false, false, false), now.Add(time.Minute))
	if len(openKinds(t, h, m)) != 0 {
		t.Fatalf("alert before %v: %v", downAfter, openKinds(t, h, m))
	}
	h.evaluateChecks(m, rep(false, false, false), now.Add(3*time.Minute))
	kinds := openKinds(t, h, m)
	for _, k := range []string{"service:nginx", "service:node", "volume:/as3"} {
		if kinds[k] != Critical {
			t.Errorf("%s: %v", k, kinds)
		}
	}
	h.evaluateChecks(m, rep(true, true, true), now.Add(4*time.Minute))
	if len(openKinds(t, h, m)) != 0 {
		t.Errorf("still open: %v", openKinds(t, h, m))
	}
	if len(rec.events) != 6 { // 3 opened, 3 resolved
		t.Errorf("events = %d: %+v", len(rec.events), rec.events)
	}

	// Old agents send nothing: no alerts.
	h.evaluateChecks(m, &report.Report{Agent: "0.7.3"}, now.Add(10*time.Minute))
	h.evaluateChecks(m, &report.Report{Agent: "0.7.3"}, now.Add(20*time.Minute))
	if len(openKinds(t, h, m)) != 0 {
		t.Errorf("old agent: %v", openKinds(t, h, m))
	}
}

func TestCerts(t *testing.T) {
	h, m, _ := testHub(t)
	now := time.Now().UTC()
	ms, _ := h.machineSettings(m.ID)
	at := func(days int) *time.Time { t := now.Add(time.Duration(days)*24*time.Hour + time.Hour); return &t }
	certs := []report.Cert{
		{Name: "a.it", Serial: "1", NotAfter: at(60)},
		{Name: "b.it", Serial: "2", NotAfter: at(15)},
		{Name: "www.b.it", Serial: "2", NotAfter: at(15)},
		{Name: "c.it", Serial: "3", NotAfter: at(3)},
		{Name: "d.it", Serial: "1", NotAfter: at(60), Error: "il certificato servito non comprende d.it"},
	}
	h.evaluateCerts(m, certs, ms, now)
	kinds := openKinds(t, h, m)
	want := map[string]Level{"cert:b.it": Warning, "cert:c.it": Critical, "certname:d.it": Warning}
	if len(kinds) != len(want) {
		t.Fatalf("alerts = %v", kinds)
	}
	for k, l := range want {
		if kinds[k] != l {
			t.Errorf("%s = %v, want %v", k, kinds[k], l)
		}
	}
	if a, _ := h.store.OpenAlerts(m.ID); !strings.Contains(alertText(a, "cert:b.it"), "rinnovo automatico non funziona") {
		t.Errorf("cause = %q", alertText(a, "cert:b.it"))
	}
	// Renewed on disk, web server not reloaded: same alert, other cause.
	certs[1].FileNotAfter = at(85)
	h.evaluateCerts(m, certs, ms, now)
	if a, _ := h.store.OpenAlerts(m.ID); !strings.Contains(alertText(a, "cert:b.it"), "non è stato ricaricato") {
		t.Errorf("not loaded = %q", alertText(a, "cert:b.it"))
	}
	// Renewed: alerts closed. Empty list: nothing changes.
	certs[1].NotAfter, certs[2].NotAfter, certs[3].NotAfter = at(90), at(90), at(90)
	certs[4].Error = ""
	h.evaluateCerts(m, certs, ms, now)
	h.evaluateCerts(m, nil, ms, now)
	if len(openKinds(t, h, m)) != 0 {
		t.Errorf("still open: %v", openKinds(t, h, m))
	}
}

func TestURLAlert(t *testing.T) {
	h, m, rec := testHub(t)
	now := time.Now().UTC()
	fail := func() map[string]*urlResult {
		return map[string]*urlResult{"a.it": {Error: "connessione rifiutata"}, "b.it": {OK: true, Status: 200}}
	}
	h.saveURLs(m, fail(), now)
	if len(openKinds(t, h, m)) != 0 {
		t.Fatal("alert after one failure")
	}
	h.saveURLs(m, fail(), now)
	if openKinds(t, h, m)[kindURLs] != Critical {
		t.Fatalf("no alert after two failures")
	}
	h.saveURLs(m, map[string]*urlResult{"a.it": {OK: true}, "b.it": {OK: true}}, now)
	if len(openKinds(t, h, m)) != 0 || len(rec.events) != 2 {
		t.Errorf("alerts %v, events %+v", openKinds(t, h, m), rec.events)
	}
}

func TestOutsideOff(t *testing.T) {
	h, m, rec := testHub(t)
	now := time.Now().UTC()
	down := map[string]*urlResult{"vpn.it": {Error: "connessione rifiutata"}}
	h.saveURLs(m, down, now)
	h.saveURLs(m, map[string]*urlResult{"vpn.it": {Error: "connessione rifiutata", Fails: 1}}, now)
	if openKinds(t, h, m)[kindURLs] != Critical {
		t.Fatal("no alert to close")
	}
	off := "0"
	if _, err := h.store.SetSetting("test", Setting{MachineID: m.ID, Key: "outside_check"}, &off); err != nil {
		t.Fatal(err)
	}
	h.checkURLs(t.Context())
	if len(openKinds(t, h, m)) != 0 || len(rec.events) != 1 {
		t.Errorf("alerts %v, events %+v", openKinds(t, h, m), rec.events)
	}
	if h.state().urls[m.ID] != nil {
		t.Error("results from outside kept")
	}
	ms, _ := h.machineSettings(m.ID)
	if !ms.NoOutside {
		t.Error("setting not read")
	}
}

func TestURLAlertAfterRestart(t *testing.T) {
	h, m, rec := testHub(t)
	now := time.Now().UTC()
	fail := func() map[string]*urlResult { return map[string]*urlResult{"a.it": {Error: "connessione rifiutata"}} }
	h.saveURLs(m, fail(), now)
	h.saveURLs(m, fail(), now)
	h.checks = nil // the hub restarts: results from outside are lost
	h.checksOnce = sync.Once{}
	h.saveURLs(m, fail(), now)
	if openKinds(t, h, m)[kindURLs] != Critical || len(rec.events) != 1 {
		t.Errorf("alerts %v, events %+v", openKinds(t, h, m), rec.events)
	}
}

func alertText(open []Alert, kind string) string {
	for _, a := range open {
		if a.Kind == kind {
			return a.Message
		}
	}
	return ""
}
