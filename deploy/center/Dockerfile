FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ENV GOPROXY=https://goproxy.cn,direct CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG TARGETOS
ARG TARGETARCH
RUN LDFLAGS="-s -w -X github.com/lanmusec/teleporter/shared/version.Version=$VERSION -X github.com/lanmusec/teleporter/shared/version.Commit=$COMMIT" && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "$LDFLAGS" -o /out/tcenter ./center && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "$LDFLAGS" -o /out/trelay ./relay

FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates iproute2

# Relay-only image: trelay binary only.
FROM runtime AS relay
COPY --from=build /out/trelay /usr/local/bin/trelay

# Center-only image (default target): tcenter binary only.
FROM runtime AS center
COPY --from=build /out/tcenter /usr/local/bin/tcenter
