MODULE    := github.com/lanmusec/teleporter
TARGETS   := tcenter=center trelay=relay
PLATFORMS := linux/amd64 linux/arm64

VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X $(MODULE)/shared/version.Version=$(VERSION) -X $(MODULE)/shared/version.Commit=$(COMMIT) -X $(MODULE)/shared/version.Date=$(DATE)

.PHONY: build build-all gateway engine client-driver nethelper nethelper-host vet test check-layout web clean center-pkg relay-pkg packages gw-pkg overlay-poc

build:
	@mkdir -p bin
	@for t in $(TARGETS); do \
		bin=$${t%%=*}; pkg=$${t#*=}; \
		go build -ldflags '$(LDFLAGS)' -o bin/$$bin ./$$pkg || exit 1; \
	done

build-all:
	@mkdir -p bin
	@for t in $(TARGETS); do for plat in $(PLATFORMS); do \
		bin=$${t%%=*}; pkg=$${t#*=}; \
		CGO_ENABLED=0 GOOS=$${plat%/*} GOARCH=$${plat#*/} go build -ldflags '$(LDFLAGS)' -o bin/$$bin-$${plat%/*}-$${plat#*/} ./$$pkg || exit 1; \
	done; done
	@for plat in $(PLATFORMS); do \
		CGO_ENABLED=0 GOOS=$${plat%/*} GOARCH=$${plat#*/} go build -ldflags '$(LDFLAGS)' -o bin/tgateway-$${plat%/*}-$${plat#*/} ./gateway || exit 1; \
	done

gateway:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/tgateway-linux-amd64 ./gateway

overlay-poc:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/overlay-gateway-poc ./spikes/overlay-gateway-poc

# Headless production-engine client for isolated Linux E2E (not shipped).
client-driver:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/tporter-client-driver ./test/overlay/client-driver

# Privileged net-helper (Linux in Phase 2; macOS/Windows backends follow).
nethelper:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/tporter-net-helper ./porter/nethelper

# Host-platform engine/helper binaries for running the Electron app locally.
engine:
	@mkdir -p bin
	go build -ldflags '$(LDFLAGS)' -o bin/tporter-engine ./porter/engine

nethelper-host:
	@mkdir -p bin
	go build -ldflags '$(LDFLAGS)' -o bin/tporter-net-helper ./porter/nethelper

vet:
	go vet ./...

test:
	go test ./...

check-layout:
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./proto ./shared/... | grep -E 'teleporter/(center|relay|gateway)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: proto/shared must not import roles"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./gateway/... | grep -E 'teleporter/(center|relay)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: gateway must not import center/relay"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./center/... | grep -E 'teleporter/relay(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: center must not import relay"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./relay/... | grep -E 'teleporter/center(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: relay must not import center"; echo "$$bad"; exit 1; fi
	@echo "layout ok"

# 构建控制台前端 dist（VERSION 与 Go ldflags 同源，供版本一致性校验）
web:
	cd center/console && npm ci --no-audit --no-fund && VERSION=$(VERSION) npm run build

# 中心离线包（tcenter 镜像 + PostgreSQL/nginx/redis + 控制台）
center-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/center/pack.sh

# 中继离线包（trelay 镜像 + compose + 配置模板）
relay-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/relay/pack.sh

# 同时构建中心和中继离线包
packages: center-pkg relay-pkg

# 网关离线包（Linux amd64/arm64）
gw-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) DATE=$(DATE) deploy/gateway/pack.sh

clean:
	rm -rf bin center/console/dist dist
