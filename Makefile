# Logged build targets. `make` builds the dashboard and both binaries into ./bin.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GO      ?= go

.PHONY: all web server collector test test-integration lint demo docker clean

all: web server collector

web:
	cd web && npm ci --no-audit --no-fund && npm run build
	find internal/webui/dist -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +
	cp -r web/dist/. internal/webui/dist/

server:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/logged-server ./cmd/logged-server

collector:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/logged-collector ./cmd/logged-collector

# Cross-compiled collector builds for on-site appliances.
collector-all:
	for p in linux/amd64 linux/arm64 linux/arm; do \
		os=$${p%/*}; arch=$${p#*/}; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/logged-collector-$$os-$$arch ./cmd/logged-collector; \
	done

test:
	$(GO) vet ./...
	$(GO) test ./...

# Runs the store/metadata suites against real databases as well.
test-integration:
	LOGGED_TEST_CLICKHOUSE=$${LOGGED_TEST_CLICKHOUSE:-http://127.0.0.1:8123} \
	LOGGED_TEST_POSTGRES=$${LOGGED_TEST_POSTGRES:-postgres://postgres@127.0.0.1:5432/logged_test?sslmode=disable} \
	$(GO) test ./internal/store/ ./internal/meta/ -count=1

lint:
	test -z "$$(gofmt -l cmd internal)"
	cd web && npm run typecheck

demo: web server
	./bin/logged-server --demo

docker:
	docker build -t logged-server:$(VERSION) -f Dockerfile .
	docker build -t logged-collector:$(VERSION) -f Dockerfile.collector .

clean:
	rm -rf bin web/dist
	find internal/webui/dist -mindepth 1 -maxdepth 1 ! -name .gitkeep -exec rm -rf {} +
