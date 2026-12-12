#!/usr/bin/env bash
# Deploy the Kia API container on the Oracle box.
#
# Same shape and reasoning as benchbot-deploy.sh: the flags live in a script on
# the host so they cannot be forgotten when a person or a model retypes a
# docker run. Build with the old container still serving, health check the new
# one, and roll back if it never comes up.
#
# Version-controlled at deploy/kia-deploy.sh in the Kia-Android-Widget repo.
# The host copy must match. This script cannot deploy itself - git pull updates
# the checkout, not /home/opc/bin - so scp it after editing.
set -euo pipefail

# One checkout, one container per car. With no argument this deploys Lee's
# EV6 exactly as it always has (kia-api on :5000, kia.env). A second car gets
# its own name, so its own env file (its own Kia login and SECRET_KEY), its own
# container and image (so a rollback of one never touches the other), and its
# own loopback port behind its own nginx server block:
#
#   kia-deploy.sh          -> kia-api      :5000  /home/opc/kia.env
#   kia-deploy.sh ev9      -> kia-api-ev9  :5001  /home/opc/kia-ev9.env
#
# Add a car by adding a line to the case below; ports are fixed here rather
# than derived so that one never moves under nginx.
INSTANCE="${1:-}"
case "$INSTANCE" in
  "")  PORT=5000 ;;
  ev9) PORT=5001 ;;
  *)   echo "FATAL: unknown instance '$INSTANCE' (add it to kia-deploy.sh)"; exit 1 ;;
esac
SUFFIX="${INSTANCE:+-$INSTANCE}"

REPO=/home/opc/kia-android-widget
ENV_FILE=/home/opc/kia${SUFFIX}.env
NAME=kia-api${SUFFIX}
IMAGE=kia-api${SUFFIX}
LOG=/home/opc/kia-deploy${SUFFIX}.log

exec > >(tee -a "$LOG") 2>&1
echo "=== $(date -Is) deploy $NAME starting ==="

# Refuse rather than come up misconfigured: without the env file the app starts
# happily and then 503s on every request with no credentials.
[ -f "$ENV_FILE" ] || { echo "FATAL: $ENV_FILE missing"; exit 1; }
[ -d "$REPO" ]     || { echo "FATAL: $REPO missing"; exit 1; }

cd "$REPO"

# On a branch, tracking something, and that something is what you think: this
# script ran happily for two sessions against a checkout sitting on a stale
# feature branch, pulling nothing and rebuilding the same code every time.
BRANCH=$(git rev-parse --abbrev-ref HEAD)
[ "$BRANCH" = "main" ] || { echo "FATAL: on branch '$BRANCH', expected main"; exit 1; }

git pull --ff-only
SHA=$(git rev-parse --short HEAD)
echo "deploying $SHA"

# Keep the current image so a bad build has something to fall back to.
if docker image inspect "$IMAGE:latest" >/dev/null 2>&1; then
  docker tag "$IMAGE:latest" "$IMAGE:previous"
  echo "tagged current image as :previous"
fi

# Build while the old container is still serving - a failed build costs nothing.
docker build -f deploy/Dockerfile --build-arg GIT_SHA="$SHA" -t "$IMAGE:latest" .

start_container() {
  local tag="$1"
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker run -d \
    --name "$NAME" \
    --restart unless-stopped \
    --env-file "$ENV_FILE" \
    -p 127.0.0.1:${PORT}:5000 \
    "$IMAGE:$tag"
}

echo "starting $IMAGE:latest"
start_container latest

# /health needs no credentials and no Kia call, so it answers immediately once
# the app is up. Anything slower would be testing the car, not the deploy.
for i in $(seq 1 30); do
  if curl -fsS -m 5 "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    echo "healthy after ${i}s"

    # Ask the thing that is actually running what it is, rather than trusting
    # that the build and the checkout agreed.
    RUNNING=$(curl -fsS -m 5 "http://127.0.0.1:${PORT}/health" \
      | sed -n 's/.*"revision":"\([^"]*\)".*/\1/p')
    if [ "$RUNNING" != "$SHA" ]; then
      echo "FATAL: serving '$RUNNING' but deployed '$SHA' - rolling back"
      start_container previous
      exit 1
    fi
    echo "serving $RUNNING"
    docker image prune -f >/dev/null 2>&1 || true
    echo "=== $(date -Is) deploy OK ==="
    exit 0
  fi
  sleep 1
done

echo "FATAL: never became healthy - rolling back"
docker logs --tail 40 "$NAME" || true
if docker image inspect "$IMAGE:previous" >/dev/null 2>&1; then
  start_container previous
  echo "rolled back to :previous"
else
  echo "no :previous image to roll back to - container left stopped"
  docker rm -f "$NAME" >/dev/null 2>&1 || true
fi
exit 1
