// xwdmonitor: agent e hub del sistema di monitoraggio Heartbeat.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"xwdmonitor/internal/agent"
	"xwdmonitor/internal/checks"
	"xwdmonitor/internal/hub"
	"xwdmonitor/internal/metrics"
	"xwdmonitor/internal/update"
)

// version è impostata da build.sh con -ldflags.
var version = "dev"

const usage = `uso: xwdmonitor <comando>

comandi:
  agent [-config file] [-once]   invia lo stato della macchina all'hub
  certfiles                      scrive le scadenze dei file dei certificati per l'agent (come root; lo fa anche update)
  enroll -hub … -key … -name …   registra la macchina sull'hub (lo usa l'installer)
  hub <comando>                  hub centrale (xwdmonitor hub help)
  report                         stampa lo stato della macchina senza inviarlo
  sites [-root cartella]         stampa lo stato delle installazioni web senza inviarlo
  update [-force]                installa l'ultima release firmata (come root; lo lancia il timer)
  version                        stampa la versione`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "agent":
		err = agent.Main(os.Args[2:], version)
	case "enroll":
		err = agent.Enroll(os.Args[2:])
	case "hub":
		err = hub.Main(os.Args[2:], version)
	case "report":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		r := metrics.Collect(version)
		(&checks.Collector{}).Add(r)
		err = enc.Encode(r)
	case "certfiles":
		if err = checks.WriteCertFiles(); err == nil {
			var data []byte
			if data, err = os.ReadFile(checks.CertFilesPath()); err == nil {
				fmt.Println(string(data))
			}
		}
	case "update":
		err = update.Main(os.Args[2:], version)
	case "sign":
		err = update.Sign(os.Args[2:])
	case "sites":
		err = agent.PrintSites(os.Args[2:], version)
	case "version":
		fmt.Println("xwdmonitor", version)
	case "-h", "help":
		fmt.Println(usage)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.SetFlags(0)
		log.Fatal("xwdmonitor: ", err)
	}
}
