FROM node:22 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY internal/webui/dist/placeholder.txt /src/internal/webui/dist/placeholder.txt
RUN npm run build

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist/ ./internal/webui/dist/
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ostrog ./cmd/ostrog \
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ostrog /ostrog
# The audit database lives here; mount a volume over it.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/ostrog
# The nonroot user of the base image, by number: Kubernetes can check "runAsNonRoot" only against a number.
USER 65532:65532
EXPOSE 8181 8082 8090
HEALTHCHECK --interval=5s --timeout=3s --retries=30 CMD ["/ostrog", "healthcheck"]
ENTRYPOINT ["/ostrog"]
CMD ["serve", "-config", "/etc/ostrog/ostrog.yaml", "-audit-db", "/var/lib/ostrog/audit.db"]
