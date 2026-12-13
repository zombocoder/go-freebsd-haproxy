.PHONY: all build test test-unit test-race test-live fmt fmt-check vet lint \
	golden clean remote help

# Works with both FreeBSD make and GNU make: no GNU-only functions.

GOCMD=go
GOTEST=$(GOCMD) test
TEST_FLAGS=

# Remote FreeBSD test host used by `make remote T=<target>`.
TEST_HOST?=freebsd-test
REMOTE_DIR?=go-freebsd-haproxy
T?=test-unit

all: fmt-check vet build

##@ Build

build: ## Build all packages and the CLI (no cgo needed)
	CGO_ENABLED=0 $(GOCMD) build ./...
	CGO_ENABLED=0 $(GOCMD) build -o haproxyctl ./cmd/haproxyctl

##@ Testing

test: test-unit ## Alias for test-unit

test-unit: ## Unit tests (rendering, validation, fake binary and sockets)
	$(GOTEST) $(TEST_FLAGS) -count=1 ./...

# On FreeBSD the race detector refuses to run with ASLR enabled.
test-race: ## Unit tests with the race detector (Linux/macOS)
	@if [ "$$(uname -s)" = FreeBSD ]; then \
		echo "test-race: the Go race detector needs ASLR disabled on FreeBSD; run it on Linux or macOS"; \
		exit 1; \
	fi
	$(GOTEST) $(TEST_FLAGS) -count=1 -race ./...

golden: ## Rewrite testdata/sample.cfg from the sample model
	$(GOTEST) -count=1 -run '^TestGolden$$' . -update

test-live: ## Live tests against installed HAProxy in a disposable VNET jail (root, test hosts only)
	sh scripts/vnet-test.sh $(EVIDENCE)

##@ Code quality

fmt: ## Format Go sources
	gofmt -w .

fmt-check: ## Fail if any file is not gofmt-formatted
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Not gofmt-formatted:"; echo "$$out"; exit 1; fi

vet: ## go vet for this OS and both FreeBSD architectures
	$(GOCMD) vet ./...
	GOOS=freebsd GOARCH=amd64 $(GOCMD) vet ./...
	GOOS=freebsd GOARCH=arm64 $(GOCMD) vet ./...

lint: fmt-check vet ## fmt-check + vet (+ staticcheck when installed)
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; fi

##@ Remote FreeBSD host

remote: ## Copy the tree to TEST_HOST and run `make T` there
	git ls-files -z -co --exclude-standard | COPYFILE_DISABLE=1 tar --null -T - -cf - | \
		ssh $(TEST_HOST) sh -c "'rm -rf $(REMOTE_DIR) && mkdir -p $(REMOTE_DIR) && tar -xf - -C $(REMOTE_DIR) 2>/dev/null'"
	ssh $(TEST_HOST) sh -c "'cd $(REMOTE_DIR) && make $(T)'"

##@ Maintenance

clean: ## Remove build artifacts
	$(GOCMD) clean
	rm -f coverage.out haproxyctl haproxy.test

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} \
		/^##@/ { printf "\n%s\n", substr($$0, 5) } \
		/^[a-zA-Z0-9_-]+:.*## / { printf "  %-18s %s\n", $$1, $$2 }' Makefile
