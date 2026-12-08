#!/bin/zsh
# Compila xwdmonitor per tutte le piattaforme in build/ (binari statici, senza cgo) e completa
# install.sh con versione e impronte dei binari (build/install.sh, quello pubblicato nella release).
# Uso: ./build.sh [versione]   (predefinita: la data di oggi)
set -euo pipefail
cd "${0:A:h}"

repo="lucaangelelli/XWD-Monitor"
version="${1:-$(date +%Y.%m.%d)}"
rm -rf build
mkdir -p build

go vet ./...
sums=""
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
	os="${target%/*}"
	arch="${target#*/}"
	out="build/xwdmonitor-$os-$arch"
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$out" .
	sums+="$os-$arch) sum=$(shasum -a 256 "$out" | cut -c1-64) ;;\n"
	echo "$out"
done
awk -v repo="$repo" -v version="$version" -v sums="$sums" '
	/^@SUMS@$/ { printf "%s", sums; next }
	{ gsub("lucaangelelli/XWD-Monitor", repo); gsub("@VERSION@", version); print }
' install.sh > build/install.sh
sh -n build/install.sh
echo build/install.sh
(cd build && shasum -a 256 xwdmonitor-* install.sh > SHA256SUMS)
