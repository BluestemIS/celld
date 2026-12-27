.PHONY: test build build-linux build-freebsd clean

test:
	go test -v -race ./...

build: build-linux build-freebsd

build-linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/celld-linux-amd64 ./cmd/celld

build-freebsd:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/celld-freebsd-amd64 ./cmd/celld

clean:
	rm -rf bin
