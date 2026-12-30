.PHONY: test build build-linux build-freebsd clean

test:
	go test -v -race ./...

build: build-linux build-freebsd

build-linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/rhizod-linux-amd64 ./cmd/rhizod

build-freebsd:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/rhizod-freebsd-amd64 ./cmd/rhizod

clean:
	rm -rf bin
