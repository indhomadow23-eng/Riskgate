# Stage 1: build the authenticator JAR
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY risk-authenticator/pom.xml .
RUN mvn -q dependency:go-offline
COPY risk-authenticator/src ./src
RUN mvn -q package -DskipTests

# Stage 2: Keycloak with the provider installed
FROM quay.io/keycloak/keycloak:26.0.7
COPY --from=build /src/target/adaptive-mfa-authenticator.jar /opt/keycloak/providers/
# Login theme: keycloak.v2 plus a prompt() fallback for passkey registration
COPY themes/ /opt/keycloak/themes/
RUN /opt/keycloak/bin/kc.sh build
