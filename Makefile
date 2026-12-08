BINARY := vpsguard
VERSION ?= v0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: test build build-linux demo clean

test:
	go vet ./...
	go test -v ./...

build:
	go build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/vpsguard

build-linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/vpsguard
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/vpsguard

demo:
	go run ./cmd/vpsguard --demo --html demo-report.html

clean:
	rm -rf $(BINARY) $(BINARY).exe dist demo-report.html
