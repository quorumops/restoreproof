BIN ?= /tmp/restoreproof

.PHONY: build test vet check run-verify run-harness clean

build:
	go build -o $(BIN) ./cmd/restoreproof

test:
	go test ./...

vet:
	go vet ./...

check: vet test build

run-verify: build
	$(BIN) verify --restore-point $(RP) --ledger ledger

run-harness: build
	$(BIN) harness --restore-point $(RP) --markdown

clean:
	rm -rf ledger $(BIN)
