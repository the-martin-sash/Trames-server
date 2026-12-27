#!/usr/bin/env bash
# Trames-server: ставит команду trames и открывает её.
#   curl -fsSL https://raw.githubusercontent.com/the-martin-sash/Trames-server/main/install.sh -o install.sh && sudo bash install.sh
set -euo pipefail

REPO=the-martin-sash/Trames-server
APP=/opt/trames-server
die() { printf '✗ %s\n' "$1" >&2; exit 1; }

main() {
    [[ $EUID == 0 ]] || die 'Нужны права root: sudo bash install.sh'
    command -v apt-get >/dev/null || die 'Нужна Ubuntu 26.04 или 24.04'
    local work
    work=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf -- '$work'" EXIT

    echo 'Готовлю сервер…'
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    apt-get -o DPkg::Lock::Timeout=300 update -qq
    apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends \
        python3 curl ca-certificates openssl tar ufw qrencode iproute2 sudo openssh-server >/dev/null

    if [[ -n ${TRAMES_SOURCE:-} ]]; then
        cp -r -- "$TRAMES_SOURCE" "$work/src"
    else
        curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 \
            "https://codeload.github.com/$REPO/tar.gz/refs/heads/main" -o "$work/src.tar.gz" ||
            die 'Не удалось скачать Trames-server с GitHub'
        mkdir "$work/src"
        tar -xzf "$work/src.tar.gz" -C "$work/src" --strip-components=1 --no-same-owner
    fi
    python3 -E -s "$work/src/main.py" version >/dev/null || die 'Скачанная версия не запускается, прежняя не тронута'

    rm -rf -- "$APP.new"
    mkdir -m 0755 "$APP.new"
    cp -r -- "$work/src/app" "$work/src/main.py" "$APP.new/"
    find "$APP.new" -name __pycache__ -prune -exec rm -rf -- {} +
    chown -R root:root "$APP.new"
    chmod -R u=rwX,go=rX "$APP.new"
    rm -rf -- "$APP.old"
    [[ ! -d $APP ]] || mv -- "$APP" "$APP.old"
    mv -- "$APP.new" "$APP"
    rm -rf -- "$APP.old"
    printf '#!/bin/sh\nexec /usr/bin/python3 -E -s %s/main.py "$@"\n' "$APP" > /usr/local/bin/trames
    chmod 0755 /usr/local/bin/trames
    echo 'Команда trames установлена.'
    [[ ${1:-} == --no-start ]] || START=1
}

START=0
main "$@"
if [[ $START == 1 ]]; then
    if [[ -t 0 && -t 1 ]]; then exec /usr/local/bin/trames; fi
    echo 'Запустите: sudo trames'
fi
