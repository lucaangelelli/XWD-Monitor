#!/bin/zsh
# Pubblica una release su GitHub: compila, firma release.json, crea il tag vVERSIONE e carica
# binari, install.sh, SHA256SUMS e release.json con la firma. Le macchine installano e si aggiornano sempre dall'ultima release.
# Uso: ./release.sh VERSIONE
set -euo pipefail
cd "${0:A:h}"

version="${1:?uso: ./release.sh VERSIONE}"
if [[ -n "$(git status --porcelain)" ]]; then
	echo "release.sh: ci sono modifiche non registrate in git" >&2
	exit 1
fi
# Chiave privata di firma: nel Portachiavi del Mac (account xwdmonitor-release); copia in
# Heartbeat/Keys/xwdmonitor-release-key.txt. Senza firma le macchine non si aggiornano da sole.
key=$(security find-generic-password -a xwdmonitor-release -s xwdmonitor -w) ||
	{ echo "release.sh: manca la chiave di firma nel Portachiavi (account xwdmonitor-release)" >&2; exit 1; }
./build.sh "$version"
XWDMONITOR_SIGN_KEY="$key" go run . sign build/release.json
git tag "v$version"
git push origin HEAD "v$version"
gh release create "v$version" build/* --title "xwdmonitor $version" --notes "Installazione e aggiornamento: vedi README."
