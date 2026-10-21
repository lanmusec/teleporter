FROM golang:1.26-alpine AS build
ENV GOPROXY=https://goproxy.cn,direct CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
RUN go build -trimpath -ldflags "-s -w -X github.com/lanmusec/teleporter/internal/version.Version=$VERSION -X github.com/lanmusec/teleporter/internal/version.Commit=$COMMIT" -o /out/ ./cmd/...

FROM alpine:3.20
RUN apk add --no-cache ca-certificates iproute2
COPY --from=build /out/ /usr/local/bin/
# olreg / olrel 直接运行；olgw 在容器中还需 --cap-add NET_ADMIN 与 /dev/net/tun
