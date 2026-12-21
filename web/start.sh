#!/bin/bash
# Threatlint Web UI startup script
export PATH="$HOME/.nvm/versions/node/v22.22.3/bin:$PATH"
cd "$(dirname "$0")"
if [ ! -d node_modules ]; then
  echo "Installing dependencies..."
  npm install
fi
echo ""
echo "  Threatlint Web UI"
echo "  Open the one-time launch link printed below (press Enter here for a new one)."
echo ""
exec node server.js
