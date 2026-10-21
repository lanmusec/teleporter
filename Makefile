MODULE    := github.com/lanmusec/teleporter
BINS      := olreg olrel olgw
PLATFORMS := linux/amd64 linux/arm64

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) -X $(MODULE)/internal/version.Commit=$(COMMIT) -X $(MODULE)/internal/version.Date=$(DATE)

.PHONY: build build-all vet test web clean control-pkg gw-pkg

build:
	@mkdir -p bin
	@for bin in $(BINS); do \
		go build -ldflags '$(LDFLAGS)' -o bin/$$bin ./cmd/$$bin || exit 1; \
	done

build-all:
	@mkdir -p bin
	@for bin in $(BINS); do for plat in $(PLATFORMS); do \
		GOOS=$${plat%/*} GOARCH=$${plat#*/} go build -ldflags '$(LDFLAGS)' -o bin/$$bin-$${plat%/*}-$${plat#*/} ./cmd/$$bin || exit 1; \
	done; done

vet:
	go vet ./...

test:
	go test ./...

# 构建控制台前端 dist（VERSION 与 Go ldflags 同源，供版本一致性校验）
web:
	cd web && npm ci --no-audit --no-fund && VERSION=$(VERSION) npm run build

# 打控制面离线包（镜像+dist+部署文件 → dist/overlink-control-<version>.tar.gz）
control-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/pack.sh

# 打网关离线包（linux/amd64 + linux/arm64 交叉编译 → dist/overlink-gateway-<version>-linux-<arch>.tar.gz）
gw-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/pack-gateway.sh

clean:
	rm -rf bin web/dist dist
