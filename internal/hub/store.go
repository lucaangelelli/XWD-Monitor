package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

// I tempi sono salvati in secondi Unix. I token non sono salvati: solo il loro SHA-256.
const schema = `
CREATE TABLE IF NOT EXISTS users (
	id         INTEGER PRIMARY KEY,
	name       TEXT NOT NULL UNIQUE,
	token_hash TEXT NOT NULL UNIQUE,
	created    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS machines (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE,
	token_hash  TEXT NOT NULL UNIQUE,
	created     INTEGER NOT NULL,
	last_seen   INTEGER,
	last_report TEXT
);
CREATE TABLE IF NOT EXISTS reports (
	machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	time       INTEGER NOT NULL,
	data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_machine_time ON reports(machine_id, time);
CREATE TABLE IF NOT EXISTS alerts (
	id         INTEGER PRIMARY KEY,
	machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
	kind       TEXT NOT NULL,
	level      TEXT NOT NULL,
	message    TEXT NOT NULL,
	started    INTEGER NOT NULL,
	resolved   INTEGER
);
CREATE INDEX IF NOT EXISTS alerts_open ON alerts(machine_id, kind) WHERE resolved IS NULL;
CREATE TABLE IF NOT EXISTS devices (
	token       TEXT PRIMARY KEY,
	user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	environment TEXT NOT NULL,
	updated     INTEGER NOT NULL
);
`

// Device è un iPhone che riceve le push. Environment è "sandbox" (app installata da Xcode) o
// "production".
type Device struct {
	Token       string
	Environment string
}

// SaveDevice registra il dispositivo per l'utente; se il token c'era già lo aggiorna.
func (s *Store) SaveDevice(userID int64, token, environment string) error {
	_, err := s.db.Exec(`INSERT INTO devices (token, user_id, environment, updated) VALUES (?, ?, ?, ?)
		ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id, environment = excluded.environment, updated = excluded.updated`,
		token, userID, environment, time.Now().Unix())
	return err
}

func (s *Store) DeleteDevice(token string) error {
	_, err := s.db.Exec(`DELETE FROM devices WHERE token = ?`, token)
	return err
}

func (s *Store) Devices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT token, environment FROM devices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.Token, &d.Environment); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

var errNotFound = errors.New("non trovato")

type Store struct {
	db *sql.DB
}

type Machine struct {
	ID         int64
	Name       string
	Created    time.Time
	LastSeen   *time.Time
	LastReport []byte
}

type Alert struct {
	ID        int64
	MachineID int64
	Machine   string
	Kind      string
	Level     Level
	Message   string
	Started   time.Time
	Resolved  *time.Time
}

func openStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	// Una sola connessione: SQLite non ama le scritture concorrenti e il carico è minimo.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func newToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func unix(t *int64) *time.Time {
	if t == nil {
		return nil
	}
	v := time.Unix(*t, 0).UTC()
	return &v
}

// AddMachine registra una macchina e restituisce il suo token (mostrato una volta sola).
func (s *Store) AddMachine(name string) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(`INSERT INTO machines (name, token_hash, created) VALUES (?, ?, ?)`, name, hash, time.Now().Unix())
	return token, err
}

// DeleteMachine toglie una macchina con il suo storico e i suoi avvisi (ON DELETE CASCADE).
func (s *Store) DeleteMachine(name string) (*Machine, error) {
	m, err := s.machine(`WHERE name = ?`, name)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(`DELETE FROM machines WHERE id = ?`, m.ID)
	return m, err
}

// AddUser registra un utente dell'app e restituisce il suo token (mostrato una volta sola).
func (s *Store) AddUser(name string) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(`INSERT INTO users (name, token_hash, created) VALUES (?, ?, ?)`, name, hash, time.Now().Unix())
	return token, err
}

func (s *Store) MachineByToken(token string) (*Machine, error) {
	return s.machine(`WHERE token_hash = ?`, hashToken(token))
}

func (s *Store) Machine(id int64) (*Machine, error) {
	return s.machine(`WHERE id = ?`, id)
}

func (s *Store) machine(where string, arg any) (*Machine, error) {
	ms, err := s.machines(where, arg)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, errNotFound
	}
	return &ms[0], nil
}

func (s *Store) Machines() ([]Machine, error) {
	return s.machines(`ORDER BY name COLLATE NOCASE`)
}

func (s *Store) machines(tail string, args ...any) ([]Machine, error) {
	rows, err := s.db.Query(`SELECT id, name, created, last_seen, last_report FROM machines `+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Machine
	for rows.Next() {
		var m Machine
		var created int64
		var lastSeen *int64
		var lastReport *string
		if err := rows.Scan(&m.ID, &m.Name, &created, &lastSeen, &lastReport); err != nil {
			return nil, err
		}
		m.Created = time.Unix(created, 0).UTC()
		m.LastSeen = unix(lastSeen)
		if lastReport != nil {
			m.LastReport = []byte(*lastReport)
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

func (s *Store) UserByToken(token string) (int64, string, error) {
	var id int64
	var name string
	err := s.db.QueryRow(`SELECT id, name FROM users WHERE token_hash = ?`, hashToken(token)).Scan(&id, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", errNotFound
	}
	return id, name, err
}

// SaveReport aggiorna l'ultimo stato della macchina e aggiunge il report allo storico.
func (s *Store) SaveReport(machineID int64, now time.Time, data []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE machines SET last_seen = ?, last_report = ? WHERE id = ?`, now.Unix(), string(data), machineID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO reports (machine_id, time, data) VALUES (?, ?, ?)`, machineID, now.Unix(), string(data)); err != nil {
		return err
	}
	return tx.Commit()
}

// Reports restituisce i report di una macchina dal più vecchio al più recente.
func (s *Store) Reports(machineID int64, since time.Time) ([][]byte, error) {
	rows, err := s.db.Query(`SELECT data FROM reports WHERE machine_id = ? AND time >= ? ORDER BY time`, machineID, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list [][]byte
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		list = append(list, []byte(data))
	}
	return list, rows.Err()
}

// SilentMachines restituisce le macchine che non mandano report da prima di "before"
// (comprese quelle registrate e mai arrivate).
func (s *Store) SilentMachines(before time.Time) ([]Machine, error) {
	return s.machines(`WHERE COALESCE(last_seen, created) < ?`, before.Unix())
}

func (s *Store) Purge(before time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM reports WHERE time < ?`, before.Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM alerts WHERE resolved IS NOT NULL AND resolved < ?`, before.Unix())
	return err
}

const alertColumns = `SELECT a.id, a.machine_id, m.name, a.kind, a.level, a.message, a.started, a.resolved
	FROM alerts a JOIN machines m ON m.id = a.machine_id `

func (s *Store) alerts(tail string, args ...any) ([]Alert, error) {
	rows, err := s.db.Query(alertColumns+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Alert
	for rows.Next() {
		var a Alert
		var started int64
		var resolved *int64
		if err := rows.Scan(&a.ID, &a.MachineID, &a.Machine, &a.Kind, &a.Level, &a.Message, &started, &resolved); err != nil {
			return nil, err
		}
		a.Started = time.Unix(started, 0).UTC()
		a.Resolved = unix(resolved)
		list = append(list, a)
	}
	return list, rows.Err()
}

// OpenAlerts restituisce gli avvisi aperti di una macchina, o di tutte con machineID 0.
func (s *Store) OpenAlerts(machineID int64) ([]Alert, error) {
	if machineID == 0 {
		return s.alerts(`WHERE a.resolved IS NULL ORDER BY a.started DESC`)
	}
	return s.alerts(`WHERE a.resolved IS NULL AND a.machine_id = ? ORDER BY a.started DESC`, machineID)
}

// RecentAlerts restituisce gli avvisi aperti o chiusi da "since" in poi.
func (s *Store) RecentAlerts(since time.Time) ([]Alert, error) {
	return s.alerts(`WHERE a.resolved IS NULL OR a.resolved >= ? ORDER BY a.started DESC`, since.Unix())
}

func (s *Store) OpenAlert(machineID int64, kind string) (*Alert, error) {
	list, err := s.alerts(`WHERE a.resolved IS NULL AND a.machine_id = ? AND a.kind = ?`, machineID, kind)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

func (s *Store) InsertAlert(machineID int64, kind string, level Level, message string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO alerts (machine_id, kind, level, message, started) VALUES (?, ?, ?, ?, ?)`,
		machineID, kind, level, message, now.Unix())
	return err
}

func (s *Store) UpdateAlert(id int64, level Level, message string) error {
	_, err := s.db.Exec(`UPDATE alerts SET level = ?, message = ? WHERE id = ?`, level, message, id)
	return err
}

func (s *Store) ResolveAlert(id int64, now time.Time) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved = ? WHERE id = ?`, now.Unix(), id)
	return err
}
