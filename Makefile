# The agent serves a Unix socket, as ssh-agent does: it runs on these.
OSES := darwin linux

.PHONY: generate vet test cover vuln licenses notices lint tidy release

generate:
	go generate ./...

# vet each platform the agent runs on.
vet:
	@for os in $(OSES); do GOOS=$$os go vet ./... || exit 1; done

test:
	go test -race ./...

cover:
	go test -cover ./...

# Needs the network, for the vulnerability database.
vuln:
	govulncheck ./...

LICENSES_ALLOWED := Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT

# The organization's own modules are not third parties: their license is
# LICENSE.
OWN := github.com/smartcard-go

# Every dependency's license must be one this project may ship under.
licenses:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool check ./... --ignore $(OWN) --allowed_licenses=$(LICENSES_ALLOWED) || exit 1; \
	done

# The license texts that go with the released binaries.
notices:
	@tool=$$(go tool -modfile=tools/go.mod -n go-licenses); tmp=$$(mktemp -d); \
	rm -rf $(CURDIR)/THIRD_PARTY_LICENSES; \
	for os in $(OSES); do \
		GOOS=$$os GOARCH=amd64 $$tool save ./cmd/piv-ssh-agent --ignore $(OWN) --save_path=$$tmp/$$os --force || exit 1; \
		chmod -R u+w $$tmp/$$os; \
		mkdir -p $(CURDIR)/THIRD_PARTY_LICENSES && cp -R $$tmp/$$os/. $(CURDIR)/THIRD_PARTY_LICENSES/ || exit 1; \
	done; \
	rm -rf $$tmp

lint:
	golangci-lint run ./...

tidy:
	go mod tidy
	cd tools && go mod tidy

# Tag the next version on main and push it, which starts the release workflow.
# BUMP is next (the default: what svu works out from the commits, at least a
# patch), or patch, minor or major.
BUMP ?= next

release:
	@test "$$(git branch --show-current)" = main || { echo "release from main" >&2; exit 1; }
	@test -z "$$(git status --porcelain)" || { echo "the working tree has changes" >&2; exit 1; }
	@git fetch --quiet --tags origin main
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "main differs from origin/main: pull or push first" >&2; exit 1; }
	@tag=$$(go tool -modfile=tools/go.mod svu $(BUMP)) && \
	echo "tagging $$tag at $$(git rev-parse --short HEAD)" && \
	git tag "$$tag" && git push origin "$$tag"
