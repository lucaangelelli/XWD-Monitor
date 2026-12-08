# XWD-Monitor

`xwdmonitor`: agent e hub del sistema privato di monitoraggio dei server Xweb, letto dall'app iPhone
Heartbeat. Solo monitoraggio e avvisi: l'agent legge lo stato della macchina (carico, memoria, dischi)
e lo invia all'hub ogni minuto; non apre porte e non esegue comandi.

Binario unico in Go, statico, per Linux e macOS (Intel e ARM).

## Installare l'agent
La riga completa (indirizzo dell'hub, impronta del suo certificato e token della macchina) la stampa
l'hub:

```sh
sudo -u xwdmonitor /usr/local/bin/xwdmonitor hub add-machine "Nome macchina"
```

e va incollata sulla macchina da un utente con sudo:

```sh
curl -fsSL https://github.com/lucaangelelli/XWD-Monitor/releases/latest/download/install.sh | sudo sh -s -- --hub https://HUB:8443 --fingerprint IMPRONTA --token TOKEN
```

L'installer scarica il binario dell'ultima release controllandone l'impronta SHA-256, crea l'utente di
sistema (`xwdmonitor` su Linux, `_xwdmonitor` su macOS), scrive `/etc/xwdmonitor/agent.json`, prova
un invio all'hub e installa il servizio (systemd o launchd).

## Aggiornare
Sulla macchina, la stessa riga senza parametri (la config resta quella che c'è):

```sh
curl -fsSL https://github.com/lucaangelelli/XWD-Monitor/releases/latest/download/install.sh | sudo sh
```

## Togliere una macchina
Dopo aver disinstallato l'agent, sull'hub:

```sh
sudo -u xwdmonitor /usr/local/bin/xwdmonitor hub remove-machine "Nome macchina"
```

toglie la macchina con il suo storico e i suoi avvisi; il suo token non vale più.

## Compilare e pubblicare
- `./build.sh VERSIONE`: binari in `build/` e `build/install.sh` completato con versione e impronte.
- `./release.sh VERSIONE`: compila, crea il tag `vVERSIONE` e pubblica la release su GitHub.
