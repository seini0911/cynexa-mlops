#!/usr/bin/env bash
# Run on the server from a clean checkout: deploy/deploy.sh
# Builds the checked-out commit and releases it. If that fails, the previous one is put back.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -z $(git status --porcelain) ]] || { echo "uncommitted changes: refusing" >&2; exit 1; }
tag=$(git rev-parse --short=12 HEAD)
set -a; . ./.env; set +a
previous=$(cat .release 2>/dev/null || true)

# Shared server: never be the project that fills the disk.
free_gb=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
if (( free_gb < 15 )); then echo "only ${free_gb} GB free, refusing" >&2; exit 1; fi

# A private builder, removed afterwards with its cache. The shared Docker cache is not touched.
build() {
  docker buildx create --name cynexa-mlops-build --driver docker-container \
    --driver-opt memory=3g,cpu-quota=200000,cpu-period=100000 >/dev/null
  trap 'docker buildx rm cynexa-mlops-build >/dev/null' EXIT
  for target in api worker; do
    docker buildx build --builder cynexa-mlops-build --load --target "$target" \
      -t "cynexa-mlops-$target:$tag" --progress quiet .
  done
}

release() { TAG=$1 docker compose up -d --wait --wait-timeout 300; }

check() {
  local url="https://$SITE_HOST:$SITE_PORT" code
  local curl=(curl -sS --max-time 20 --resolve "$SITE_HOST:$SITE_PORT:127.0.0.1" -o /dev/null -w '%{http_code}')
  # Caddy needs a moment to open its port. Other answers are judged at once.
  for _ in {1..10}; do "${curl[@]}" "$url/healthz" >/dev/null 2>&1 && break; sleep 2; done
  code=$("${curl[@]}" "$url/healthz")
  [[ $code == 200 ]] || { echo "/healthz answered $code" >&2; return 1; }
  code=$("${curl[@]}" "$url/metrics")
  [[ $code == 404 ]] || { echo "/metrics must not be public, got $code" >&2; return 1; }
  code=$("${curl[@]}" "$url/v1/top?limit=1")
  # 503 is right on a first start: the worker is still training.
  [[ $code == 200 || $code == 503 ]] || { echo "/v1/top answered $code" >&2; return 1; }
}

docker image inspect "cynexa-mlops-worker:$tag" "cynexa-mlops-api:$tag" >/dev/null 2>&1 || build
if release "$tag" && check; then
  echo "$tag" > .release
  echo "released $tag"
  # Keep this release and the one before it; delete only this project's older images.
  for name in api worker; do
    docker images "cynexa-mlops-$name" --format '{{.Tag}}' | grep -vxF -e "$tag" -e "${previous:-none}" |
      xargs -r -I{} docker rmi "cynexa-mlops-$name:{}" || true
  done
else
  echo "release failed" >&2
  if [[ -n $previous ]]; then echo "restoring $previous" >&2; release "$previous"; fi
  exit 1
fi
