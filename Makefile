# The checks are independent: "make -j4 check" runs them in parallel.
VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

# Tailscale features left out of the build: sending logs, requests to the box
# (UPnP), commands of the coordination server, incoming services, routes and
# exit nodes. The tests use the same tags.
empty :=
space := $(empty) $(empty)
comma := ,
OMIT := logtail netlog portmapper debugportmapper c2n remoteconfig clientupdate \
	oauthkey identityfederation acme serve ssh webclient peerapiserver \
	useroutes advertiseroutes useexitnode advertiseexitnode captiveportal
export GOFLAGS := -tags=$(subst $(space),$(comma),$(patsubst %,ts_omit_%,$(strip $(OMIT))))

# Checks that the deliverable was really built without these features.
OMITTED := @f() { go version -m "$$1" | grep -q -- "$(GOFLAGS)" || { echo "$$1: build tags missing"; exit 1; }; }; f

.PHONY: goflags check fmt-check mod-check vet test test-race lab-build build-linux build-linux-amd64 build-linux-arm64 clean

goflags:
	@echo "$(GOFLAGS)"

check: fmt-check mod-check vet test test-race

fmt-check:
	@files=$$(gofmt -l .) || exit 1; \
	if [ -n "$$files" ]; then echo "gofmt needed:"; echo "$$files"; exit 1; fi

mod-check:
	go mod verify
	go mod tidy -diff

# The *_linux.go code is analyzed even from a Mac.
vet:
	go vet ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go vet ./...

test:
	CGO_ENABLED=0 go test -count=1 ./...

test-race:
	CGO_ENABLED=1 go test -race -count=1 ./...

build-linux: build-linux-amd64 build-linux-arm64

build-linux-amd64:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/probe-linux-amd64 ./cmd/probe
	$(OMITTED) dist/probe-linux-amd64
	file dist/probe-linux-amd64 | grep 'ELF 64-bit.*x86-64.*statically linked'

build-linux-arm64:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/probe-linux-arm64 ./cmd/probe
	$(OMITTED) dist/probe-linux-arm64
	file dist/probe-linux-arm64 | grep 'ELF 64-bit.*ARM aarch64.*statically linked'

# Binaries of the labs, then run by scripts/lab-p*.sh.
lab-build:
	@mkdir -p dist/lab
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o dist/lab/ ./cmd/probe ./test/labtool

clean:
	rm -rf dist
