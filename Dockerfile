FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ostrog ./cmd/ostrog \
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ostrog /ostrog
# The audit database lives here; mount a volume over it.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/ostrog
USER nonroot
EXPOSE 8181 8082 8090
HEALTHCHECK --interval=5s --timeout=3s --retries=30 CMD ["/ostrog", "healthcheck"]
ENTRYPOINT ["/ostrog"]
CMD ["serve", "-config", "/etc/ostrog/ostrog.yaml", "-audit-db", "/var/lib/ostrog/audit.db"]
