BINARY  := sopdet
VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST    := dist

.PHONY: build cross test vet fmt clean sign-public sign-private publish-public publish-private \
        check fmt-check schema-check analyzer compat-check equivalence-check signing-test replay-test

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/$(BINARY)

cross:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-windows-amd64.exe ./cmd/$(BINARY)
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-windows-arm64.exe ./cmd/$(BINARY)
	GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 ./cmd/$(BINARY)
	GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-arm64 ./cmd/$(BINARY)
	GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-darwin-arm64 ./cmd/$(BINARY)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin dist

# --- verification gate ------------------------------------------------------
# One entry point for agents and CI. Runs formatting, vet, tests, schema
# parity across the two implementations, and PSScriptAnalyzer when available.

fmt-check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	@echo "gofmt clean"

schema-check:
	@cmp -s schema/inventory.schema.json powershell/inventory.schema.json \
		&& echo "schema copies match" \
		|| { echo "schema drift: schema/ and powershell/ differ"; exit 1; }

analyzer:
	@if command -v pwsh >/dev/null 2>&1; then \
		pwsh -NoProfile -Command '$$r = @(); $$r += Invoke-ScriptAnalyzer -Path powershell -Recurse -Severity Warning,Error; $$r += Invoke-ScriptAnalyzer -Path scripts -Recurse -Severity Warning,Error; if ($$r) { $$r | Format-Table RuleName,ScriptName,Line,Message -AutoSize | Out-String | Write-Host; exit 1 }' \
			&& echo "PSScriptAnalyzer clean"; \
	else echo "pwsh not found; skipping PSScriptAnalyzer"; fi

compat-check:
	@if command -v pwsh >/dev/null 2>&1; then \
		pwsh -NoProfile -Command '$$r = Invoke-ScriptAnalyzer -Path powershell/Invoke-SopdetInventory.ps1 -Settings powershell/analyzer-settings.psd1 -Severity Warning,Error; if ($$r) { $$r | Format-Table RuleName,Line,Message -AutoSize | Out-String | Write-Host; exit 1 }' \
			&& echo "PowerShell 3.0 compatibility clean"; \
	else echo "pwsh not found; skipping compatibility check"; fi

signing-test:
	@if command -v pwsh >/dev/null 2>&1; then \
		pwsh -NoProfile -File scripts/test-sign-artifacts.ps1; \
	else echo "pwsh not found; skipping signing tests"; fi

replay-test:
	@if command -v pwsh >/dev/null 2>&1; then \
		pwsh -NoProfile -File scripts/test-inventory-replay.ps1; \
	else echo "pwsh not found; skipping PowerShell replay tests"; fi

check: fmt-check vet test schema-check analyzer compat-check equivalence-check signing-test replay-test
	@echo "verification gate passed"

# Windows-only: collects with both implementations back-to-back and fails on
# drift. Skips everywhere else (the PowerShell collector is Windows-only).
equivalence-check:
ifeq ($(OS),Windows_NT)
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run-equivalence.ps1
else
	@echo "equivalence-check: Windows-only; skipping"
endif

# --- signing and publishing -------------------------------------------------
# Runs on a Windows signing host with Azure Artifact Signing configured
# (see scripts/artifact-signing.env.example). Public Trust -> assessment tier,
# Private Trust -> internal fleet tier.

sign-public: cross
	@mkdir -p $(DIST)/signed-public
	pwsh -NoProfile -Command './scripts/sign-artifacts.ps1 -Profile Public -File "bin/sopdet-windows-amd64.exe","bin/sopdet-windows-arm64.exe" -OutDir "$(DIST)/signed-public"'

sign-private: cross
	@mkdir -p $(DIST)/signed-private
	pwsh -NoProfile -Command './scripts/sign-artifacts.ps1 -Profile Private -File "bin/sopdet-windows-amd64.exe","bin/sopdet-windows-arm64.exe" -OutDir "$(DIST)/signed-private"'

publish-public: cross
	bash scripts/publish.sh public $(DIST)/signed-public

publish-private: sign-private
	bash scripts/publish.sh private $(DIST)/signed-private

.PHONY: secret-scan pre-push
# Local authenticated gate; keep CI/check/test targets unchanged.
secret-scan: secret-gate-python
	"$(SECRET_GATE_PYTHON)" -I scripts/secret_gate.py

pre-push: secret-gate-python
	"$(SECRET_GATE_PYTHON)" -I scripts/secret_gate.py --pre-push

# Native Windows: set MTG_SECRET_GATE_PYTHON to an approved absolute interpreter.
PYTHON ?= $(if $(filter Windows_NT,$(OS)),python,python3)

.PHONY: secret-gate-python
ifeq ($(OS),Windows_NT)
SECRET_GATE_PYTHON ?= $(MTG_SECRET_GATE_PYTHON)
else
SECRET_GATE_PYTHON ?= $(PYTHON)
endif

secret-gate-python:
ifeq ($(OS),Windows_NT)
	$(if $(or $(findstring :/,$(subst \,/,$(SECRET_GATE_PYTHON))),$(filter //%,$(subst \,/,$(SECRET_GATE_PYTHON)))),,$(error UNAVAILABLE: set MTG_SECRET_GATE_PYTHON to an approved absolute Python path outside all Git checkouts; publication blocked))
endif
