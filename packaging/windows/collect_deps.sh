#!/usr/bin/env bash
# Collect the programs, Qt plugins and every DLL they need into one directory.
set -euo pipefail

if [[ $# -lt 4 ]]; then
    echo "usage: $0 <mingw-bin> <qt-plugins> <destination> <executable>..." >&2
    exit 2
fi

mingw_bin=$1
qt_plugins=$2
destination=$3
shift 3

mkdir -p "$destination"
cp "$@" "$destination/"

for plugin in \
    platforms/qwindows.dll \
    tls/qopensslbackend.dll tls/qschannelbackend.dll tls/qcertonlybackend.dll \
    networkinformation/qnetworklistmanager.dll \
    sqldrivers/qsqlite.dll \
    imageformats/qico.dll; do
    mkdir -p "$destination/$(dirname "$plugin")"
    cp "$qt_plugins/$plugin" "$destination/$plugin"
done
# Loaded at run time, so not listed as a dependency.
cp "$mingw_bin"/libssl-3-x64.dll "$mingw_bin"/libcrypto-3-x64.dll "$destination/"

# Follow the dependencies of everything collected so far, including plugins.
mapfile -t queue < <(find "$destination" -type f \( -name '*.dll' -o -name '*.exe' \))
while [[ ${#queue[@]} -gt 0 ]]; do
    current=${queue[0]}
    queue=("${queue[@]:1}")
    while read -r dependency; do
        # Anything not in the MinGW directory is part of Windows.
        if [[ ! -e $destination/$dependency && -f $mingw_bin/$dependency ]]; then
            cp "$mingw_bin/$dependency" "$destination/"
            queue+=("$destination/$dependency")
        fi
    done < <(x86_64-w64-mingw32-objdump -p "$current" | awk '/DLL Name:/ { print $3 }')
done

cp "$(dirname "${BASH_SOURCE[0]}")/../../LICENSE" "$destination/LICENSE.txt"
