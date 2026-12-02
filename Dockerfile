# syntax=docker/dockerfile:1
# ---- build stage ----
FROM golang:1.26-alpine AS builder
LABEL "language"="go"
WORKDIR /src

# Cache deps first. Pure Go SQLite (modernc.org/sqlite) needs no CGO or build-base.
COPY go.mod go.sum* ./
RUN go mod download

COPY . .
ARG APP_VERSION=v2.0.0
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/yeagoo/opencode-go-dashboard/version.Version=${APP_VERSION}" \
    -o /out/opencode-go .

# ---- runtime stage ----
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata su-exec && \
    addgroup -S app && adduser -S app -G app
WORKDIR /app
COPY --from=builder /out/opencode-go /app/opencode-go

# Persistent SQLite volume lives under /data.
# When upgrading from v1 root-owned /data volumes, fix ownership once before dropping to app.
RUN mkdir -p /data && chown -R app:app /data /app && \
    printf '#!/bin/sh\nset -eu\ndata_dir="$(dirname "${DB_PATH:-/data/opencode-sw.db}")"\nif [ "$(id -u)" = "0" ]; then\n  mkdir -p "$data_dir"\n  chown -R app:app "$data_dir"\n  exec su-exec app /app/opencode-go "$@"\nfi\nexec /app/opencode-go "$@"\n' > /app/docker-entrypoint.sh && \
    chmod 0755 /app/docker-entrypoint.sh
ENV DB_PATH=/data/opencode-sw.db \
    PORT=3000 \
    GIN_MODE=release
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/readyz || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
