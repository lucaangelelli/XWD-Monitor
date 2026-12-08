#!/bin/zsh
# Pubblica una release su GitHub: compila, crea il tag vVERSIONE e carica binari, install.sh e
# SHA256SUMS. Le macchine installano e si aggiornano sempre dall'ultima release.
# Uso: ./release.sh VERSIONE
set -euo pipefail
cd "${0:A:h}"

version="${1:?uso: ./release.sh VERSIONE}"
if [[ -n "$(git status --porcelain)" ]]; then
	echo "release.sh: ci sono modifiche non registrate in git" >&2
	exit 1
fi
./build.sh "$version"
git tag "v$version"
git push origin HEAD "v$version"
gh release create "v$version" build/* --title "xwdmonitor $version" --notes "Installazione e aggiornamento: vedi README."
