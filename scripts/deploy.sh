#!/usr/bin/env bash
# Deploy one release of auth-sso to Cloud Run: deploy without traffic, check, then shift traffic.
#
#   scripts/deploy.sh render DIR   write the filled YAML to DIR (no cloud calls; used by CI)
#   scripts/deploy.sh release      run the release (needs gcloud logged in as the deploy account)
#
# Inputs (environment): TAG (git tag, for example v1.2.3) and IMAGE (repository/auth-sso@sha256:...).
# Optional: ENV_FILE (default deploy/prod.env).
set -euo pipefail

cd "$(dirname "$0")/.."
ENV_FILE=${ENV_FILE:-deploy/prod.env}
OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
MARKERS='${IMAGE} ${REVISION_SUFFIX} ${TRAFFIC} ${PROJECT_ID} ${REGION} ${SERVICE} ${SERVICE_ACCOUNT} ${DB_USER} ${DB_CONNECTION_NAME} ${DB_NAME} ${SECRET_ENCRYPTION_KEY} ${SECRET_ADMIN_PASSWORD} ${SECRET_GOOGLE_CLIENT_SECRET} ${NETWORK} ${SUBNETWORK} ${ISSUER_URI} ${GOOGLE_CLIENT_ID} ${GOOGLE_ALLOWED_DOMAINS} ${BRAND_NAME}'

die() { echo "error: $*" >&2; exit 1; }

load_env() {
  [[ -n ${TAG:-} ]] || die "TAG is required"
  [[ -n ${IMAGE:-} ]] || die "IMAGE is required"
  [[ $TAG =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "TAG must look like v1.2.3"
  [[ $IMAGE =~ @sha256:[0-9a-f]{64}$ ]] || die "IMAGE must be pinned by digest"
  set -a; source "$ENV_FILE"; set +a
  # A revision name allows lowercase letters, digits and '-'. v1.2.3 becomes v1-2-3.
  REVISION_SUFFIX=$(printf '%s' "$TAG" | tr 'A-Z.' 'a-z-')
  export IMAGE REVISION_SUFFIX
}

# render OUT TRAFFIC_BLOCK. Markers that stay empty on purpose: GOOGLE_ALLOWED_DOMAINS (no limit on
# sign-up) and, only when rendering for a check, GOOGLE_CLIENT_ID.
render() {
  TRAFFIC=$2 envsubst "$MARKERS" <deploy/service.yaml >"$1"
  if grep -nE '\$\{[A-Z_]+\}' "$1"; then die "unfilled marker in $1"; fi
  # The issuer URL is the token "iss". A plain-http or localhost value breaks every client.
  [[ $ISSUER_URI =~ ^https://[a-z0-9.-]+$ ]] || die "ISSUER_URI must be an https URL without a path"
}

# The revision that serves 100% of traffic now. Prints nothing when the service does not exist yet.
# Stops when the service exists but traffic is split, because a release must not guess.
current_revision() {
  local json
  json=$(gcloud run services describe "$1" --region "$REGION" --project "$PROJECT_ID" --format=json 2>/dev/null) || return 0
  jq -er '[.status.traffic[]? | select(.percent == 100)][0].revisionName' <<<"$json" ||
    die "$1 exists but no revision has 100% of traffic; fix the traffic split by hand first"
}

traffic_block() { # traffic_block PREVIOUS_REVISION
  if [[ -n $1 ]]; then
    # Pin traffic to the old revision, so the new revision gets none until the startup probe passed.
    printf '  traffic:\n    - revisionName: %s\n      percent: 100' "$1"
  else
    printf '  traffic:\n    - latestRevision: true\n      percent: 100'
  fi
}

release() {
  load_env
  [[ -n ${GOOGLE_CLIENT_ID:-} ]] || die "GOOGLE_CLIENT_ID in $ENV_FILE is empty: make the Google OAuth client first"

  local previous
  previous=$(current_revision "$SERVICE")
  echo "::group::Deploy $SERVICE (previous: ${previous:-none})"
  render "$OUT/service.yaml" "$(traffic_block "$previous")"
  gcloud run services replace "$OUT/service.yaml" --region "$REGION" --project "$PROJECT_ID"
  echo "::endgroup::"

  # `services replace` waits until the new revision is Ready. Its startup probe calls /actuator/health, so a
  # revision that fails the probe (for example a failed database login or migration) stops the release here,
  # before any traffic moves.
  if [[ -n $previous ]]; then
    gcloud run services update-traffic "$SERVICE" --region "$REGION" --project "$PROJECT_ID" \
      --to-revisions "$SERVICE-$REVISION_SUFFIX=100"
  fi

  {
    echo "### Release $TAG"
    echo "- Image: \`$IMAGE\`"
    echo "- $SERVICE: \`${previous:-none}\` -> \`$SERVICE-$REVISION_SUFFIX\`"
    if [[ -z $previous ]]; then
      echo "- First release. Next: set \`auth_service_exists = true\` in the terraform repo (docs/runbooks/auth-sso.md)."
    fi
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

case ${1:-} in
  render)
    [[ -n ${2:-} ]] || die "usage: deploy.sh render DIR"
    load_env; mkdir -p "$2"
    render "$2/service.yaml" "$(traffic_block "")"
    ;;
  release) release ;;
  *) die "usage: deploy.sh render DIR | release" ;;
esac
