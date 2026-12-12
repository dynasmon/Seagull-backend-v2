FROM golang:1.26.12-trixie@sha256:d4ca7b1da911392371dfaa6475e733b7a6426da36ab8d28ccc7b0899c8191cf9 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG COMPONENT
ARG VERSION=dev
ARG REVISION=unknown

RUN test -n "${COMPONENT}" && test -d "./cmd/${COMPONENT}"
RUN CGO_ENABLED=0 GOFLAGS=-mod=readonly go build \
    -trimpath \
    -ldflags "-s -w \
      -X github.com/dynasmon/Seagull-backend-v2/internal/platform/buildinfo.version=${VERSION} \
      -X github.com/dynasmon/Seagull-backend-v2/internal/platform/buildinfo.revision=${REVISION}" \
    -o /out/component "./cmd/${COMPONENT}"

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/component /usr/local/bin/component

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/component"]
