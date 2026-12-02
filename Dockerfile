# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM oven/bun:1.4.5-debian AS build-admin-ui
WORKDIR /ui
COPY control/adminui/package.json control/adminui/bun.lock ./
RUN bun install --frozen-lockfile
COPY control/adminui/ ./
RUN bun run build

FROM golang:alpine AS builder
RUN apk --no-cache add git ca-certificates tzdata
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=0.1.0

FROM builder AS build-control
COPY --from=build-admin-ui /ui/dist /src/control/adminui/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X gamescale/internal/cli.Version=${VERSION} -X gamescale/internal/updater.BuildDisabled=true" \
    -o /bin/gamescale-control ./control/cmd/gamescale-control

FROM builder AS build-server
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X gamescale/internal/cli.Version=${VERSION} -X gamescale/internal/updater.BuildDisabled=true" \
    -o /bin/gamescale-server ./server/cmd/gamescale-server

FROM alpine:3.21 AS control
RUN apk --no-cache add ca-certificates tzdata
RUN addgroup -g 10001 -S appgroup && adduser -u 10001 -S appuser -G appgroup
WORKDIR /data
RUN chown -R appuser:appgroup /data
COPY --from=build-control /bin/gamescale-control /usr/local/bin/gamescale-control
USER appuser
EXPOSE 8080
VOLUME ["/data"]
ENV GAMESCALE_LISTEN_ADDR=":8080" \
    GAMESCALE_DB_PATH="/data/gamescale.db"
ENTRYPOINT ["/usr/local/bin/gamescale-control"]

FROM alpine:3.21 AS server
RUN apk --no-cache add ca-certificates tzdata
RUN addgroup -g 10001 -S appgroup && adduser -u 10001 -S appuser -G appgroup
WORKDIR /data
RUN chown -R appuser:appgroup /data
COPY --from=build-server /bin/gamescale-server /usr/local/bin/gamescale-server
USER appuser
VOLUME ["/data"]
ENV GAMESCALE_STATE_DIR="/data"
ENTRYPOINT ["/usr/local/bin/gamescale-server"]
