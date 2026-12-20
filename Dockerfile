# Build: Gradle with a JDK 25. Run: a JRE 25 as a non-root user.
FROM eclipse-temurin:25-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle build.gradle ./
COPY gradle ./gradle
# Fetch the dependencies in their own layer, so a code change does not download them again.
RUN ./gradlew --no-daemon --quiet dependencies > /dev/null
COPY src ./src
RUN ./gradlew --no-daemon --quiet bootJar -x test

FROM eclipse-temurin:25-jre
COPY --from=build /src/build/libs/app.jar /app/app.jar
USER 65532:65532
EXPOSE 9000
# Compact object headers: less heap and GC work (also set in scripts/run-aot.sh). The heap follows the
# memory limit of the container. An out-of-memory error ends the process, so Cloud Run starts a new one.
ENTRYPOINT ["java", "-XX:+UseCompactObjectHeaders", "-XX:MaxRAMPercentage=75", "-XX:+ExitOnOutOfMemoryError", "-jar", "/app/app.jar"]
