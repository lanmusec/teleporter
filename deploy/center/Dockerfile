FROM golang:1.26-alpine AS build
ENV GOPROXY=https://goproxy.cn,direct CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
RUN LDFLAGS="-s -w -X github.com/lanmusec/teleporter/shared/version.Version=$VERSION -X github.com/lanmusec/teleporter/shared/version.Commit=$COMMIT" && \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/tcenter ./center && \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/trelay ./relay && \
    go build -trimpath -ldflags "$LDFLAGS" -o /out/tgateway ./gateway

FROM alpine:3.20
RUN apk add --no-cache ca-certificates iproute2
COPY --from=build /out/ /usr/local/bin/
# tcenter / trelay 直接运行；tgateway 在容器中还需 --cap-add NET_ADMIN 与 /dev/net/tun
