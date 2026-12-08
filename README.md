# XWD-Monitor

`xwdmonitor`: agent e hub del sistema privato di monitoraggio dei server Xweb, letto dall'app iPhone
Heartbeat. Solo monitoraggio e avvisi: l'agent legge lo stato della macchina (carico, memoria, dischi)
e lo invia all'hub ogni minuto; non apre porte e non esegue comandi.

Binario unico in Go, statico, per Linux e macOS (Intel e ARM).

## Installare l'agent
Sull'hub, una volta sola, si stampa la riga fissa (indirizzo dell'hub, impronta del suo certificato e
codice di registrazione):

```sh
sudo -u xwdmonitor /usr/local/bin/xwdmonitor hub enroll-key
```

La stessa riga va bene per tutte le macchine: si incolla da un utente con sudo, cambiando il nome:

```sh
curl -fsSL https://github.com/lucaangelelli/XWD-Monitor/releases/latest/download/install.sh | sudo sh -s -- --hub https://HUB:9443 --fingerprint IMPRONTA --key CODICE --name "Nome macchina"
```

L'installer scarica il binario dell'ultima release controllandone l'impronta SHA-256, crea l'utente di
sistema (`xwdmonitor` su Linux, `_xwdmonitor` su macOS), registra la macchina sull'hub (che le dà il
suo token), scrive `/etc/xwdmonitor/agent.json`, prova un invio e installa il servizio (systemd o
launchd). Su una macchina già registrata la stessa riga aggiorna soltanto il programma.

Chi conosce il codice può solo aggiungere macchine. `hub enroll-key -new` lo cambia: le righe vecchie
smettono di funzionare, le macchine già registrate no. In alternativa `hub add-machine NOME` stampa
una riga con il token di una sola macchina (`--token` al posto di `--key`).

## Aggiornare
Dalla 0.7 le macchine si aggiornano da sole: ogni ora (timer di sistema) `xwdmonitor update`, come
root, installa l'ultima release se la firma ed25519 di `release.json` è giusta e l'impronta del
binario corrisponde. Dall'app, "Aggiorna ora" nel dettaglio della macchina lo fa partire subito.
Si controlla a mano con `sudo /usr/local/bin/xwdmonitor update`.

Le macchine con una versione prima della 0.7 vanno aggiornate una volta con la stessa riga senza
parametri (la config resta quella che c'è):

```sh
curl -fsSL https://github.com/lucaangelelli/XWD-Monitor/releases/latest/download/install.sh | sudo sh
```

## Spostare l'hub
Si copiano sul nuovo server `/etc/xwdmonitor/hub.json` (con `listen` e `public_url` nuovi, più la
chiave APNs) e `/var/lib/xwdmonitor`: certificato, impronta, token e storico restano gli stessi. Su
ogni macchina si rilancia la riga di installazione con il nuovo `--hub` (dalla 0.7.3 sposta una
macchina già registrata tenendo il suo token). Nell'app si apre
`heartbeat://setup?hub=NUOVO&fingerprint=IMPRONTA`: senza token, con la stessa impronta, tiene
l'utente che c'è.

## Togliere una macchina
Dopo aver disinstallato l'agent, sull'hub:

```sh
sudo -u xwdmonitor /usr/local/bin/xwdmonitor hub remove-machine "Nome macchina"
```

toglie la macchina con il suo storico e i suoi avvisi; il suo token non vale più.

## Compilare e pubblicare
- `./build.sh VERSIONE`: binari in `build/` e `build/install.sh` completato con versione e impronte.
- `./release.sh VERSIONE`: compila, firma `release.json` con la chiave del Portachiavi del Mac
  (account `xwdmonitor-release`), crea il tag `vVERSIONE` e pubblica la release su GitHub. Senza
  firma valida le macchine non installano la release.
