#!/bin/bash
# End-to-end tests against the real jar, with throwaway Postgres, Mailpit and a mock Google. Needs Docker, python3, openssl.
# Nothing here touches your dev database or ports 9000/5432/5433.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); E2E="$ROOT/e2e"; WORK=$(mktemp -d); JAVA=${JAVA:-java}
export E2E_ADMIN_PASSWORD=E2e-admin-password-1 PYTHONPATH="$E2E" PYTHONDONTWRITEBYTECODE=1
APP=""; MOCK=""
cleanup() { [ -n "$APP" ] && kill $APP 2>/dev/null; [ -n "$MOCK" ] && kill $MOCK 2>/dev/null; docker rm -fv authsso-e2e-pg authsso-e2e-mail >/dev/null 2>&1; rm -rf "$WORK"; }
trap cleanup EXIT
JAR=$(ls "$ROOT"/build/libs/*.jar | grep -v plain | head -1) || { echo "run ./gradlew bootJar first"; exit 1; }

db() { docker rm -fv authsso-e2e-pg >/dev/null 2>&1
  docker run -d --name authsso-e2e-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=authsso -p 5434:5432 postgres:16-alpine >/dev/null
  until docker exec authsso-e2e-pg pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done; }
start() { # optional: allowed sign-up domains
  [ -n "$APP" ] && { kill $APP; wait $APP 2>/dev/null; }
  ( cd "$WORK" && exec env SERVER_PORT=9001 AUTH_ISSUER_URI=http://localhost:9001 AUTH_PUBLIC_URL=http://localhost:9001 \
      DB_PORT=5434 SPRING_MAIL_PORT=1026 AUTH_ENCRYPTION_KEY="$KEY" AUTH_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
      GOOGLE_CLIENT_ID=mock-client GOOGLE_CLIENT_SECRET=mock-secret AUTH_GOOGLE_ISSUER_URI=http://localhost:9555 \
      AUTH_GOOGLE_ALLOWED_DOMAINS="${1:-}" "$JAVA" -jar "$JAR" --spring.profiles.active=dev > app.log 2>&1 ) & APP=$!
  for i in $(seq 1 90); do curl -sf localhost:9001/actuator/health >/dev/null && return; sleep 1; done
  echo "app did not start"; tail -40 "$WORK/app.log"; exit 1; }
FAILED=0
suite() { echo "== $1"; python3 "$E2E/$1" "${@:2}" > "$WORK/out" 2>&1 || { FAILED=1; cp "$WORK/app.log" "$ROOT/build/e2e-${1%.py}.log"; echo "   app log: build/e2e-${1%.py}.log"; }
  grep -E "^(FAIL|ALL|Traceback|  File|\w*Error)" "$WORK/out"; echo "   $(grep -c '^PASS' "$WORK/out") checks passed"; }

docker rm -f authsso-e2e-mail >/dev/null 2>&1
docker run -d --name authsso-e2e-mail -p 1026:1025 -p 8026:8025 axllent/mailpit >/dev/null
python3 "$E2E/mock_idp.py" > "$WORK/mock.log" 2>&1 & MOCK=$!
KEY=$(openssl rand -base64 32)
db; start;              suite test_oidc.py
db; start;              suite test_admin.py
db; start;              suite test_google.py
db; start allowed.test; suite test_google_domains.py
[ $FAILED = 0 ] && echo "E2E PASSED" || echo "E2E FAILED"
exit $FAILED
