.PHONY: all build test test-race test-cover lint vet fmt tidy check clean

all: check

build:
	go build ./...

test:
	go test ./...

test-race:
	go test -race ./...

test-cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

lint:
	golangci-lint run ./...

vet:
	go vet ./...

fmt:
	golangci-lint fmt

tidy:
	go mod tidy

check: build vet lint test-race

clean:
	rm -f coverage.out coverage.html
	go clean ./...

.PHONY: test-interop
test-interop:
	cd interop/typescript && npm ci --ignore-scripts --no-audit --no-fund --prefer-offline
	cd interop && GOWORK=off go test -mod=readonly -count=1 -v .
	cd examples/go-fee && GOWORK=off go run -mod=readonly .
