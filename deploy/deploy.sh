#!/usr/bin/env bash
# Runs on the server when GitHub Actions deploys. The CI deploy key is locked to this
# script in ~/.ssh/authorized_keys, so that key can do nothing else on the server.
# Everything sits inside main() so bash reads the whole file before git replaces it.
set -euo pipefail

main() {
    cd "$(dirname "$(readlink -f "$0")")/.."
    git fetch --quiet origin main
    git checkout --quiet --force -B main origin/main
    .venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt
    sudo systemctl restart urlchecker
    sleep 5
    if ! systemctl is-active --quiet urlchecker; then
        echo "urlchecker failed to start after deploy" >&2
        journalctl -u urlchecker -n 30 --no-pager >&2 || true
        exit 1
    fi
    echo "Deployed $(git rev-parse --short HEAD) and urlchecker is running"
}

main "$@"
exit
