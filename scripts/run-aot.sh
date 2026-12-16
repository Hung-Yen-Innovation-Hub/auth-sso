#!/bin/bash
# Run the distribution built by scripts/build-aot.sh. Run arguments are passed to the app.
set -euo pipefail
cd "$(dirname "$0")/.."
JAVA_HOME=${JAVA_HOME_25:-$(/usr/libexec/java_home -v 25 2>/dev/null || echo "${JAVA_HOME:?set JAVA_HOME to a JDK 25}")}
exec "$JAVA_HOME/bin/java" -XX:+UseCompactObjectHeaders -XX:AOTCache=build/aot/app.aot -jar build/aot/app.jar "$@"
