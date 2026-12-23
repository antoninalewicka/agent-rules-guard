BINARY := agent-rules-guard

.PHONY: build test lint fmt clean

build:
	go build -o $(BINARY) ./cmd/agent-rules-guard

test:
	go test -race -v ./...

lint:
	go vet ./...
	golangci-lint run

fmt:
	gofmt -s -w .

clean:
	rm -f $(BINARY) coverage.out coverage.html
