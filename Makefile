MODULE    := github.com/lanmusec/teleporter
TARGETS   := tcenter=center trelay=relay tgateway=gateway
CLIENT_ENGINE       := porter/bin/tporter-engine
CLIENT_ENGINE_PKG   := ./porter/engine
CLIENT_HELPER       := porter/bin/tporter-helper
CLIENT_HELPER_PKG   := ./porter/helper
CLIENT_NETHELPER    := porter/bin/tporter-net-helper
CLIENT_NETHELPER_PKG := ./porter/nethelper
HELPER_PLATFORMS    := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
PLATFORMS           := linux/amd64 linux/arm64

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X $(MODULE)/shared/version.Version=$(VERSION) -X $(MODULE)/shared/version.Commit=$(COMMIT) -X $(MODULE)/shared/version.Date=$(DATE)

.PHONY: build build-all vet test check-layout web clean control-pkg gw-pkg client-pkg

build:
	@mkdir -p bin porter/bin
	@for t in $(TARGETS); do \
		bin=$${t%%=*}; pkg=$${t#*=}; \
		go build -ldflags '$(LDFLAGS)' -o bin/$$bin ./$$pkg || exit 1; \
	done
	go build -ldflags '$(LDFLAGS)' -o $(CLIENT_ENGINE) $(CLIENT_ENGINE_PKG)
	go build -ldflags '$(LDFLAGS)' -o $(CLIENT_HELPER) $(CLIENT_HELPER_PKG)
	go build -ldflags '$(LDFLAGS)' -o $(CLIENT_NETHELPER) $(CLIENT_NETHELPER_PKG)

build-all:
	@mkdir -p bin porter/bin
	@for t in $(TARGETS); do for plat in $(PLATFORMS); do \
		bin=$${t%%=*}; pkg=$${t#*=}; \
		CGO_ENABLED=0 GOOS=$${plat%/*} GOARCH=$${plat#*/} go build -ldflags '$(LDFLAGS)' -o bin/$$bin-$${plat%/*}-$${plat#*/} ./$$pkg || exit 1; \
	done; done
	@for plat in $(PLATFORMS); do \
		CGO_ENABLED=0 GOOS=$${plat%/*} GOARCH=$${plat#*/} go build -ldflags '$(LDFLAGS)' -o porter/bin/tporter-engine-$${plat%/*}-$${plat#*/} $(CLIENT_ENGINE_PKG) || exit 1; \
	done
	@for plat in $(HELPER_PLATFORMS); do \
		os=$${plat%/*}; arch=$${plat#*/}; ext=; [ "$$os" = windows ] && ext=.exe; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -ldflags '$(LDFLAGS)' -o porter/bin/tporter-helper-$$os-$$arch$$ext $(CLIENT_HELPER_PKG) || exit 1; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -ldflags '$(LDFLAGS)' -o porter/bin/tporter-net-helper-$$os-$$arch$$ext $(CLIENT_NETHELPER_PKG) || exit 1; \
	done

vet:
	go vet ./...

test:
	go test ./...

check-layout:
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./proto ./shared/... | grep -E 'teleporter/(center|relay|gateway)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: proto/shared must not import roles"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./center/... | grep -E 'teleporter/(relay|gateway)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: center must not import relay/gateway"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./relay/... | grep -E 'teleporter/(center|gateway)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: relay must not import center/gateway"; echo "$$bad"; exit 1; fi
	@bad=$$(go list -f '{{.ImportPath}} {{join .Deps " "}}' ./gateway/... | grep -E 'teleporter/(center|relay)(/|$$)' || true); \
	if [ -n "$$bad" ]; then echo "layout violation: gateway must not import center/relay"; echo "$$bad"; exit 1; fi
	@echo "layout ok"

# 构建控制台前端 dist（VERSION 与 Go ldflags 同源，供版本一致性校验）
web:
	cd center/console && npm ci --no-audit --no-fund && VERSION=$(VERSION) npm run build

# 打控制面离线包（镜像+dist+部署文件 → dist/teleporter-control-<version>.tar.gz）
control-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/pack.sh

# 打 PC 客户端 Linux 安装包（AppImage + deb + rpm）；Windows/macOS 由对应平台执行
# rpm 目标需要系统安装 rpmbuild（Debian/Ubuntu: rpm 包；Fedora/RHEL: rpm-build）。
# porter/ui 的 package:win / package:mac。
client-pkg: build
	cd porter/ui && npm ci --no-audit --no-fund && npm run package:linux

# 打网关离线包（linux/amd64 + linux/arm64 交叉编译 → dist/teleporter-gateway-<version>-linux-<arch>.tar.gz）
gw-pkg:
	VERSION=$(VERSION) COMMIT=$(COMMIT) deploy/gateway/pack.sh

clean:
	rm -rf bin center/console/dist dist porter/bin porter/dist
