#!/bin/sh
# Installer dell'agent di xwdmonitor (Heartbeat).
# Modello: build.sh lo completa con versione e impronte dei binari e lo pubblica nella release,
# quindi si usa sempre quello della release, mai questo file del repository.
#
# Nuova macchina, con la riga fissa che stampa `xwdmonitor hub enroll-key` sull'hub (la macchina si
# registra da sola; senza --name usa il nome host):
#   curl -fsSL https://github.com/@REPO@/releases/latest/download/install.sh | sudo sh -s -- \
#     --hub https://HUB:9443 --fingerprint IMPRONTA --key CODICE --name "Nome macchina"
# oppure con un token già creato da `xwdmonitor hub add-machine NOME` (--token al posto di --key).
# Aggiornamento di una macchina già installata (tiene la sua config):
#   curl -fsSL https://github.com/@REPO@/releases/latest/download/install.sh | sudo sh
# Dalla 0.7 non serve più: l'installer mette anche l'aggiornamento automatico (`xwdmonitor update`
# come root ogni ora, o subito con "Aggiorna ora" nell'app), che installa solo release firmate.
set -eu

VERSION='@VERSION@'
DOWNLOAD="https://github.com/@REPO@/releases/download/v$VERSION"

fail() {
	echo "xwdmonitor: $*" >&2
	exit 1
}

hub=
fingerprint=
token=
key=
name=
while [ $# -gt 0 ]; do
	[ $# -ge 2 ] || fail "manca il valore di $1"
	case "$1" in
	--hub) hub=$2 ;;
	--fingerprint) fingerprint=$2 ;;
	--token) token=$2 ;;
	--key) key=$2 ;;
	--name) name=$2 ;;
	*) fail "opzione sconosciuta: $1" ;;
	esac
	shift 2
done
case "$hub" in
*[!A-Za-z0-9.:/_-]*) fail "indirizzo dell'hub non valido" ;;
esac
case "$fingerprint" in
*[!0-9a-f]*) fail "impronta non valida" ;;
esac
case "$token$key" in
*[!A-Za-z0-9_-]*) fail "token o codice non valido" ;;
esac
if [ -n "$token" ] && [ -n "$key" ]; then
	fail "usare --token oppure --key, non tutti e due"
fi
if [ -n "$hub$fingerprint$token$key" ] && { [ -z "$hub" ] || [ -z "$fingerprint" ] || [ -z "$token$key" ]; }; then
	fail "per una nuova macchina servono --hub, --fingerprint e --key (o --token)"
fi

[ "$(id -u)" = 0 ] || fail "serve root: ... | sudo sh -s -- ..."

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) fail "sistema non supportato: $(uname -s)" ;;
esac
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) fail "architettura non supportata: $(uname -m)" ;;
esac
# Un terminale in Rosetta dice x86_64 anche su Apple Silicon.
if [ "$os" = darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then
	arch=arm64
fi

case "$os-$arch" in
@SUMS@
*) fail "nessun binario per $os-$arch" ;;
esac

sha256() {
	(sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -c1-64
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "Scarico xwdmonitor $VERSION ($os-$arch)"
curl -fsSL "$DOWNLOAD/xwdmonitor-$os-$arch" -o "$tmp/xwdmonitor" || fail "download non riuscito"
[ "$(sha256 "$tmp/xwdmonitor")" = "$sum" ] || fail "il binario scaricato non corrisponde all'impronta attesa"
mkdir -p /usr/local/bin
install -m 755 "$tmp/xwdmonitor" /usr/local/bin/xwdmonitor
if command -v restorecon >/dev/null 2>&1; then
	restorecon /usr/local/bin/xwdmonitor || true
fi

# Utente di sistema senza shell e senza privilegi.
if [ "$os" = linux ]; then
	user=xwdmonitor
	if ! id "$user" >/dev/null 2>&1; then
		nologin=$(command -v nologin || echo /sbin/nologin)
		useradd --system --user-group --no-create-home --home-dir / --shell "$nologin" "$user"
	fi
else
	user=_xwdmonitor
	if ! id "$user" >/dev/null 2>&1; then
		used=$( (dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID) | awk '{print $2}')
		uid=300
		while echo "$used" | grep -qx "$uid"; do
			uid=$((uid + 1))
		done
		dscl . -create "/Groups/$user"
		dscl . -create "/Groups/$user" PrimaryGroupID "$uid"
		dscl . -create "/Groups/$user" RealName "xwdmonitor"
		dscl . -create "/Users/$user"
		dscl . -create "/Users/$user" UniqueID "$uid"
		dscl . -create "/Users/$user" PrimaryGroupID "$uid"
		dscl . -create "/Users/$user" RealName "xwdmonitor"
		dscl . -create "/Users/$user" UserShell /usr/bin/false
		dscl . -create "/Users/$user" NFSHomeDirectory /var/empty
		dscl . -create "/Users/$user" Password '*'
		dscl . -create "/Users/$user" IsHidden 1
	fi
fi
group=$(id -gn "$user")

config=/etc/xwdmonitor/agent.json
mkdir -p /etc/xwdmonitor
if [ -n "$key" ] && [ -f "$config" ]; then
	# Rilanciare la riga fissa su una macchina già registrata la aggiorna e basta; se l'hub ha
	# cambiato indirizzo la sposta, con lo stesso token (la prova qui sotto controlla che vada).
	current=$(sed -n 's/.*"hub": *"\([^"]*\)".*/\1/p' "$config")
	if [ "$current" != "$hub" ]; then
		token=$(sed -n 's/.*"token": *"\([^"]*\)".*/\1/p' "$config")
		[ -n "$token" ] || fail "non trovo il token della macchina in $config"
		echo "Sposto la macchina sull'hub $hub"
	else
		echo "La macchina è già registrata: aggiorno solo il programma"
	fi
elif [ -n "$key" ]; then
	name=${name:-$(hostname -s 2>/dev/null || hostname)}
	echo "Registro la macchina sull'hub come \"$name\""
	token=$(/usr/local/bin/xwdmonitor enroll -hub "$hub" -fingerprint "$fingerprint" -key "$key" -name "$name") ||
		fail "registrazione non riuscita (nome già usato? scegline un altro con --name)"
fi
if [ -n "$token" ]; then
	cat >"$config" <<EOF
{
  "hub": "$hub",
  "fingerprint": "$fingerprint",
  "token": "$token"
}
EOF
	chown "root:$group" "$config"
	chmod 640 "$config"
elif [ ! -f "$config" ]; then
	fail "questa macchina non ha ancora l'agent: per installarlo serve la riga con --key (xwdmonitor hub enroll-key sull'hub)"
fi

# Sulla macchina dell'hub l'hub passa per primo al binario nuovo: l'agent nuovo può usare API che
# l'hub vecchio non ha ancora.
if [ "$os" = linux ] && systemctl is-active --quiet xwdmonitor-hub 2>/dev/null; then
	echo "Riavvio l'hub con la versione nuova"
	systemctl restart xwdmonitor-hub
	sleep 2
fi

echo "Provo il collegamento con l'hub"
/usr/local/bin/xwdmonitor agent -once -config "$config" || fail "l'hub non risponde o non accetta il token (porta dell'hub raggiungibile?)"

if [ "$os" = linux ]; then
	# Solo lettura: legge lo stato della macchina e lo invia all'hub, non apre porte.
	cat >/etc/systemd/system/xwdmonitor-agent.service <<'EOF'
[Unit]
Description=xwdmonitor agent (Heartbeat)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/xwdmonitor agent -config /etc/xwdmonitor/agent.json
User=xwdmonitor
Group=xwdmonitor
# /run/xwdmonitor: l'agent ci crea "update" quando l'app chiede di aggiornare subito.
RuntimeDirectory=xwdmonitor
Restart=always
RestartSec=10

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
MemoryMax=64M

[Install]
WantedBy=multi-user.target
EOF
	# Aggiornamento automatico: ogni ora, o subito quando l'agent crea /run/xwdmonitor/update.
	cat >/etc/systemd/system/xwdmonitor-update.service <<'EOF'
[Unit]
Description=xwdmonitor: aggiornamento all'ultima release firmata
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/xwdmonitor update
EOF
	cat >/etc/systemd/system/xwdmonitor-update.timer <<'EOF'
[Unit]
Description=xwdmonitor: controllo degli aggiornamenti ogni ora

[Timer]
OnBootSec=10min
OnUnitActiveSec=1h
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
	cat >/etc/systemd/system/xwdmonitor-update.path <<'EOF'
[Unit]
Description=xwdmonitor: aggiornamento chiesto dall'app

[Path]
PathExists=/run/xwdmonitor/update

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
	systemctl enable --quiet --now xwdmonitor-update.timer xwdmonitor-update.path
	systemctl enable --quiet xwdmonitor-agent
	systemctl restart xwdmonitor-agent
else
	label=it.xwebdesign.xwdmonitor.agent
	plist=/Library/LaunchDaemons/$label.plist
	if launchctl print "system/$label" >/dev/null 2>&1; then
		launchctl bootout "system/$label" || true
		sleep 2
	fi
	cat >"$plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>it.xwebdesign.xwdmonitor.agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/xwdmonitor</string>
		<string>agent</string>
		<string>-config</string>
		<string>/etc/xwdmonitor/agent.json</string>
	</array>
	<key>UserName</key>
	<string>_xwdmonitor</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>StandardOutPath</key>
	<string>/var/log/xwdmonitor-agent.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/xwdmonitor-agent.log</string>
</dict>
</plist>
EOF
	chown root:wheel "$plist"
	chmod 644 "$plist"
	touch /var/log/xwdmonitor-agent.log
	chown "$user:$group" /var/log/xwdmonitor-agent.log
	launchctl bootstrap system "$plist"

	# Aggiornamento automatico: ogni ora, o subito quando l'agent crea il file "update".
	mkdir -p "/Library/Application Support/xwdmonitor"
	chown "$user:$group" "/Library/Application Support/xwdmonitor"
	chmod 755 "/Library/Application Support/xwdmonitor"
	ulabel=it.xwebdesign.xwdmonitor.update
	uplist=/Library/LaunchDaemons/$ulabel.plist
	if launchctl print "system/$ulabel" >/dev/null 2>&1; then
		launchctl bootout "system/$ulabel" || true
		sleep 1
	fi
	cat >"$uplist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>it.xwebdesign.xwdmonitor.update</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/xwdmonitor</string>
		<string>update</string>
	</array>
	<key>StartInterval</key>
	<integer>3600</integer>
	<key>WatchPaths</key>
	<array>
		<string>/Library/Application Support/xwdmonitor/update</string>
	</array>
	<key>StandardOutPath</key>
	<string>/var/log/xwdmonitor-update.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/xwdmonitor-update.log</string>
</dict>
</plist>
EOF
	chown root:wheel "$uplist"
	chmod 644 "$uplist"
	launchctl bootstrap system "$uplist"
fi

echo "Agent di xwdmonitor $VERSION attivo su $(hostname)."
