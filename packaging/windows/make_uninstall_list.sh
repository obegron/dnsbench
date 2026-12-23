#!/usr/bin/env bash
# Print the NSIS commands that remove exactly the files under <directory>.
set -euo pipefail
cd -- "$1"
find . -type f -printf '%P\n' | sort | sed 's|/|\\|g; s|.*|Delete "$INSTDIR\\&"|'
find . -mindepth 1 -depth -type d -printf '%P\n' | sed 's|/|\\|g; s|.*|RMDir "$INSTDIR\\&"|'
