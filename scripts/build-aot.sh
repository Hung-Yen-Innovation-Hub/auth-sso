#!/bin/bash
# Build a fast-starting distribution in build/aot: the extracted jar plus a Java 25 AOT cache (startup is ~40% faster).
# The "training run" starts the application context once, so the database (and .env / env settings) must be reachable.
# Rebuild after every code or JDK change: a stale cache is ignored by the JVM.
#   scripts/build-aot.sh            then:  scripts/run-aot.sh [app arguments]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
JAVA_HOME=${JAVA_HOME_25:-$(/usr/libexec/java_home -v 25 2>/dev/null || echo "${JAVA_HOME:?set JAVA_HOME to a JDK 25}")}
JAVA="$JAVA_HOME/bin/java"
./gradlew bootJar -q
rm -rf build/aot
"$JAVA" -Djarmode=tools -jar "$(ls build/libs/*.jar | grep -v plain | head -1)" extract --destination build/aot >/dev/null
mv build/aot/*.jar build/aot/app.jar   # run from the project folder so that .env is found
"$JAVA" -XX:+UseCompactObjectHeaders -XX:AOTCacheOutput=build/aot/app.aot -Dspring.context.exit=onRefresh \
  -jar build/aot/app.jar "$@" > build/aot/train.log 2>&1 || { echo "training run failed, see build/aot/train.log"; exit 1; }
echo "ready: build/aot (cache $(du -h build/aot/app.aot | cut -f1))"
