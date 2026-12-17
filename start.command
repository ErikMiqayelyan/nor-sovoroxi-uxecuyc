#!/bin/bash
cd "$(dirname "$0")"
command -v node >/dev/null || { echo "Node.js-ը տեղադրված չէ։ https://nodejs.org"; exit 1; }
read -r -s -p "Ադմինի գաղտնաբառը (ստեղծիր քոնը): " ADMIN_PASSWORD; echo
export ADMIN_PASSWORD
(sleep 1; open http://127.0.0.1:4173/admin.html 2>/dev/null || xdg-open http://127.0.0.1:4173/admin.html 2>/dev/null) &
node server.js
