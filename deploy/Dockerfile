ARG VERSION=dev
ARG REVISION=unknown

FROM golang:1.26.12-trixie@sha256:d4ca7b1da911392371dfaa6475e733b7a6426da36ab8d28ccc7b0899c8191cf9 AS modules

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

FROM modules AS build

RUN mkdir /out && dpkg-query --status ca-certificates > /out/ca-certificates

COPY . .

ARG VERSION
ARG REVISION

RUN --network=none CGO_ENABLED=0 GOFLAGS=-mod=readonly go build \
    -trimpath \
    -ldflags "-s -w \
      -X github.com/dynasmon/Seagull-backend-v2/internal/platform/buildinfo.version=${VERSION} \
      -X github.com/dynasmon/Seagull-backend-v2/internal/platform/buildinfo.revision=${REVISION}" \
    -o /out/cmd/ ./cmd/...

ARG COMPONENT

RUN test -n "${COMPONENT}" && mv "/out/cmd/${COMPONENT}" /out/component

FROM scratch

ARG COMPONENT
ARG VERSION
ARG REVISION

LABEL org.opencontainers.image.title="${COMPONENT}" \
      org.opencontainers.image.source="https://github.com/dynasmon/Seagull-backend-v2" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="GPL-3.0-only"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ca-certificates /var/lib/dpkg/status.d/ca-certificates
COPY --from=build /usr/lib/os-release /etc/os-release
COPY --from=build /out/component /usr/local/bin/component

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/component"]
