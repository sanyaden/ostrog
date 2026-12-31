-- Database and role for Keycloak in the local test stand. Development password.
CREATE ROLE keycloak LOGIN PASSWORD 'keycloak-dev-only';
CREATE DATABASE keycloak OWNER keycloak;
