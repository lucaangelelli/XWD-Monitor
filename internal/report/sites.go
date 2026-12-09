package report

import "time"

// Sites è lo stato delle installazioni web della macchina (le cartelle della cartella degli
// host). L'agent lo invia ogni qualche minuto, separato dal report di ogni minuto: è più grande e
// all'hub serve solo l'ultimo.
type Sites struct {
	Agent        string    `json:"agent"`
	Time         time.Time `json:"time"`
	Today        string    `json:"today"`         // data della macchina (AAAA-MM-GG), per i log di oggi
	Root         string    `json:"root"`          // cartella degli host ("" se non trovata)
	RootDetected bool      `json:"root_detected"` // trovata dall'agent, non impostata dall'app
	BackupRoots  []string  `json:"backup_roots"`  // MASTER_BKPROOT trovati nelle installazioni
	Hosts        []Site    `json:"hosts"`
	Certs        []Cert    `json:"certs,omitempty"` // since 0.8: certificates served by nginx or Apache
	Errors       []string  `json:"errors,omitempty"`
}

// Site è una cartella della cartella degli host. Per un host ignorato dall'app c'è solo il nome:
// l'agent non ne legge niente.
type Site struct {
	Name        string      `json:"name"`
	Ignored     bool        `json:"ignored,omitempty"`
	CodeIgniter bool        `json:"codeigniter"`
	Maintenance *time.Time  `json:"maintenance,omitempty"` // in manutenzione da (writable/maintenance)
	LiveUpdate  *LiveUpdate `json:"liveupdate,omitempty"`  // solo se c'è .liveupdate
	Manager     *Manager    `json:"manager,omitempty"`     // solo per master e manager
	Logs        []LogDay    `json:"logs,omitempty"`        // oggi e ieri
	Backup      *Backup     `json:"backup,omitempty"`
	Errors      []string    `json:"errors,omitempty"` // cose che non è stato possibile leggere
}

// LiveUpdate viene da .liveupdate (solo i nomi dei repository e lo stato, mai il token) e dai log
// liveupdate-*.log dell'host e liveupdate-host-*.log del master che lo aggiorna.
type LiveUpdate struct {
	Project      string     `json:"project"`    // nome del repository del framework senza proprietario
	Repository   string     `json:"repository"` // proprietario/nome
	Branch       string     `json:"branch,omitempty"`
	Custom       string     `json:"custom,omitempty"`
	CustomBranch string     `json:"custom_branch,omitempty"`
	Node         string     `json:"node,omitempty"`
	Enabled      bool       `json:"enabled"`           // status=1
	Blocked      string     `json:"blocked,omitempty"` // contenuto di liveupdate/blocked (data)
	Last         *Run       `json:"last,omitempty"`    // ultimo esito, anche skip
	Runs         []Run      `json:"runs,omitempty"`    // ultimi esiti diversi da skip, dal più recente
	Updated      *time.Time `json:"updated,omitempty"` // ultimo "done"
}

// Manager è l'ultimo giro del LiveUpdate di un master (XWD2) o manager (Busstop), dal suo
// liveupdate-host-*.log più recente: è il giro che aggiorna le altre installazioni.
type Manager struct {
	Repository    string    `json:"repository,omitempty"`
	Started       time.Time `json:"started"`
	Result        string    `json:"result"`            // done, errors, aborted, running
	Message       string    `json:"message,omitempty"` // motivo dell'interruzione
	Installations int       `json:"installations"`
}

// Run è un'esecuzione del LiveUpdate: done, skip, disabled, locked, blocked, error, unknown.
type Run struct {
	Time    time.Time `json:"time"`
	Result  string    `json:"result"`
	Seconds int       `json:"seconds"`
}

// LogDay riassume un file writable/logs/log-AAAA-MM-GG.log: in produzione CodeIgniter scrive solo
// ERROR e più gravi. Critical comprende CRITICAL, ALERT ed EMERGENCY.
type LogDay struct {
	Date     string     `json:"date"` // AAAA-MM-GG
	Critical int        `json:"critical"`
	Error    int        `json:"error"`
	Groups   []LogGroup `json:"groups"` // i più frequenti
}

// LogGroup raccoglie i messaggi uguali (a meno dei numeri).
type LogGroup struct {
	Level   string    `json:"level"` // critical, error
	Message string    `json:"message"`
	Detail  string    `json:"detail"` // primo messaggio completo, con l'inizio dello stack
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

// Backup: solo data e dimensione dei file, mai il contenuto (i dump hanno i dati dei clienti).
type Backup struct {
	Folder  string      `json:"folder"` // cartella dei dump
	Dumps   int         `json:"dumps"`  // copie presenti
	Last    *BackupFile `json:"last,omitempty"`
	Storage *BackupFile `json:"storage,omitempty"` // archivio webstorage .tgz
}

type BackupFile struct {
	Name string    `json:"name"`
	Time time.Time `json:"time"`
	Size int64     `json:"size"`
}
