#!/usr/bin/env bash
# Prüft den Code, baut eine neue Version, pusht sie in die Registry und ergänzt den Changelog
# in README.md. Auf dem Host wird nur Docker oder Podman benötigt.
#
#   ./build.sh "Was sich geändert hat" ["Weitere Änderung" ...]     0.1.0 -> 0.1.1
#   ./build.sh minor "Neue Funktion"                                0.1.1 -> 0.2.0
#   ./build.sh major "Inkompatible Änderung"                        0.2.0 -> 1.0.0
#
# VERSION und README.md ändern sich erst nach erfolgreichem Push. Nach einem Fehler
# wird dieselbe Versionsnummer also noch einmal verwendet.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

image=${REGISTRY:-registry.vmtim.uk}/auth

bump=patch
case ${1:-} in
    patch | minor | major) bump=$1; shift ;;
esac
if [[ $# -eq 0 || -z $1 ]]; then
    echo "Bitte die Änderung angeben: ./build.sh [patch|minor|major] \"Was sich geändert hat\"" >&2
    exit 1
fi
grep -qx '## Changelog' README.md || { echo "README.md hat keinen Abschnitt '## Changelog'." >&2; exit 1; }

IFS=. read -r major minor patch <VERSION
case $bump in
    major) version=$((major + 1)).0.0 ;;
    minor) version=$major.$((minor + 1)).0 ;;
    patch) version=$major.$minor.$((patch + 1)) ;;
esac

engine=${ENGINE:-}
if [[ -z $engine ]]; then
    for candidate in docker podman; do
        if command -v "$candidate" >/dev/null; then
            engine=$candidate
            break
        fi
    done
fi
[[ -n $engine ]] || { echo "Weder docker noch podman gefunden." >&2; exit 1; }

# Ältere Docker-Versionen brauchen das für die Cache-Mounts im Dockerfile.
export DOCKER_BUILDKIT=1

echo "==> Format, Lints und Tests ($engine)"
"$engine" build --target check -t localhost/auth:check .

echo "==> Image $image:$version"
"$engine" build --target runtime --label "org.opencontainers.image.version=$version" \
    -t "$image:$version" -t "$image:latest" .

echo "==> Push"
for tag in "$version" latest; do
    "$engine" push "$image:$tag" || {
        echo "Push fehlgeschlagen. Angemeldet? $engine login ${image%%/*}" >&2
        exit 1
    }
done

entry="### $version ($(date +%Y-%m-%d))"$'\n'
for change in "$@"; do
    entry+=$'\n'"- $change"
done
new_readme=$(ENTRY=$entry awk '{ print } $0 == "## Changelog" { print "\n" ENVIRON["ENTRY"] }' README.md)
printf '%s\n' "$new_readme" >README.md
echo "$version" >VERSION

size=$("$engine" image inspect --format '{{.Size}}' "$image:$version")
echo "==> Fertig: $image:$version ($((size / 1024 / 1024)) MB), auch als :latest"
