#!/bin/sh
# ---------------------------------------------------------------------------
# Ізольований стенд аудиту OWASP NodeGoat у Docker.
#   - застосунок публікується лише на 127.0.0.1 (не видно у локальній мережі);
#   - MongoDB назовні не публікується, живе у внутрішній мережі Docker.
# Використання:
#   sh stand/run.sh vuln          # вразлива версія  -> http://127.0.0.1:4000
#   sh stand/run.sh fixed         # виправлена версія -> http://127.0.0.1:4001
#   sh stand/run.sh prove-vuln    # зібрати транскрипти доказів (stand/evidence/vuln.txt)
#   sh stand/run.sh prove-fixed   # те саме для виправленої (stand/evidence/fixed.txt)
#   sh stand/run.sh ps            # показати запущені контейнери
#   sh stand/run.sh down          # зупинити й прибрати обидва стенди
# ---------------------------------------------------------------------------
set -e
cd "$(dirname "$0")/.."
UPSTREAM_SHA=c5cb68a7084e4ae7dcc60e6a98768720a81841e8   # OWASP NodeGoat, незмінена вразлива ціль

# docker compose (v2) або docker-compose (v1)
if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi

require_docker() {
  if ! docker info >/dev/null 2>&1; then
    echo "ПОМИЛКА: демон Docker не відповідає. Запустіть Docker Desktop і повторіть." >&2
    exit 1
  fi
}

wait_up() { # $1 = url
  echo "Очікування готовності $1 ..."
  i=0
  while [ $i -lt 60 ]; do
    if curl -fs -o /dev/null "$1/login"; then echo "Готово: $1"; return 0; fi
    i=$((i+1)); sleep 2
  done
  echo "Застосунок ще не піднявся за 120 с. Перегляньте логи: $DC -p nodegoat-$2 logs web" >&2
}

prove() { # $1 = compose project, $2 = tag
  mkdir -p stand/evidence
  docker run --rm --network "$1_frontend" -e EVIDENCE_DIR=/out \
    -v "$PWD/stand:/s:ro" -v "$PWD/stand/evidence:/out" \
    node:20-alpine node /s/reproduce.js http://web:4000 "$2"
  echo "Докази збережено у stand/evidence/$2.txt"
}

case "$1" in
  vuln)
    require_docker
    if [ ! -d .vuln-src ]; then
      echo "Завантаження вихідної вразливої версії NodeGoat ($UPSTREAM_SHA) ..."
      mkdir .vuln-src
      curl -fsSL "https://codeload.github.com/OWASP/NodeGoat/tar.gz/$UPSTREAM_SHA" | tar xz -C .vuln-src --strip-components=1
    fi
    $DC -p nodegoat-vuln -f stand/docker-compose.vuln.yml up -d --build
    wait_up http://127.0.0.1:4000 vuln
    echo "ВРАЗЛИВА версія: http://127.0.0.1:4000   (вхід: user1 / User1_123, admin / Admin_123)" ;;
  fixed)
    require_docker
    $DC -p nodegoat-fixed up -d --build
    wait_up http://127.0.0.1:4001 fixed
    echo "ВИПРАВЛЕНА версія: http://127.0.0.1:4001  (вхід: user1 / User1_123, admin / Admin_123)" ;;
  prove-vuln)  require_docker; prove nodegoat-vuln vuln ;;
  prove-fixed) require_docker; prove nodegoat-fixed fixed ;;
  ps)  docker ps --filter "name=nodegoat" --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" ;;
  down)
    $DC -p nodegoat-vuln -f stand/docker-compose.vuln.yml down -v 2>/dev/null || true
    $DC -p nodegoat-fixed down -v 2>/dev/null || true
    echo "Стенди зупинено." ;;
  *) echo "usage: sh stand/run.sh vuln|fixed|prove-vuln|prove-fixed|ps|down"; exit 1 ;;
esac
