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
    go build -trimpath -ldflags "$LDFLAGS" -o /out/trelay ./relay

FROM alpine:3.20
RUN apk add --no-cache ca-certificates iproute2
COPY --from=build /out/ /usr/local/bin/
# 控制面镜像只包含 tcenter/trelay；生产 overlay 网关数据面尚未并入主分支。
