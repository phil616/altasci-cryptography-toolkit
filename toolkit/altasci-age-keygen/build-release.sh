#!/usr/bin/env bash
# CI build entry point, executed from the Go module directory.
set -euo pipefail
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOSUMDB=sum.golang.org
umask 022

# Bootstrap the lock once if it is not yet tracked. Once it is committed,
# any dependency graph or checksum drift fails the build.
if git ls-files --error-unmatch -- go.sum >/dev/null 2>&1; then
    go mod tidy
    git diff --exit-code -- go.mod go.sum
else
    echo "::warning::go.sum is not committed; exporting resolved module metadata for review"
    go mod tidy
fi
go mod verify
go test -v ./...
go vet ./...

mkdir -p dist module-metadata
cp go.mod go.sum module-metadata/
# These are public dependency names, versions and hashes, not key material.
cat go.mod go.sum

assets=()
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
    os=${target%/*}
    arch=${target#*/}
    asset="altasci-age-keygen-$os-$arch"
    if [[ "$os" == windows ]]; then asset+=".exe"; fi
    GOOS="$os" GOARCH="$arch" go build -mod=readonly -trimpath -ldflags="-s -w" -o "dist/$asset" .
    test -s "dist/$asset"
    assets+=("$asset")
done

# Include license notices of modules actually linked on the supported OSes.
license_dir=$(mktemp -d)
trap 'rm -rf -- "$license_dir"' EXIT
mkdir -p "$license_dir/go"
cp "$(go env GOROOT)/LICENSE" "$license_dir/go/"
if [[ -f "$(go env GOROOT)/PATENTS" ]]; then
    cp "$(go env GOROOT)/PATENTS" "$license_dir/go/"
fi
for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
    GOOS="${target%/*}" GOARCH="${target#*/}" go list -mod=readonly -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}{{"\t"}}{{.Dir}}{{end}}{{end}}' .
done | sed '/^$/d' | sort -u > "$license_dir/modules.tsv"
while IFS=$'\t' read -r module dir; do
    test -n "$module" && test -d "$dir"
    dest="$license_dir/modules/$module"
    mkdir -p "$dest"
    find "$dir" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' -o -iname 'copyright*' -o -iname 'authors*' \) -exec cp -- {} "$dest/" \;
    if [[ -z "$(ls -A "$dest")" ]]; then
        echo "::warning::No top-level license file found for $module; review upstream notices"
    fi
done < "$license_dir/modules.tsv"
# Avoid embedding runner-specific paths in the public license archive.
cut -f1 "$license_dir/modules.tsv" > "$license_dir/modules.txt"
rm "$license_dir/modules.tsv"
tar -czf dist/altasci-age-keygen-licenses.tar.gz -C "$license_dir" .
assets+=(altasci-age-keygen-licenses.tar.gz)

(
    cd dist
    sha256sum "${assets[@]}" > SHA256SUMS
    sha256sum -c SHA256SUMS
)
