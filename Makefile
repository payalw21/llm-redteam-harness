.DEFAULT_GOAL := help
RUN := uv run --frozen
OUT ?= runs/full
# Scanners are pinned by digest. None of them gets the Docker socket, which would hand it this machine.
GITLEAKS := zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
SEMGREP := semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
TRIVY := aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

help:  ## Show the commands
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'
check:  ## Lint, types and tests, side by side (no model, no Docker)
	@$(MAKE) -j3 lint types test
lint:
	$(RUN) ruff check . && $(RUN) ruff format --check .
types:
	$(RUN) mypy
test:
	$(RUN) pytest -q
up:  ## Start the three apps on 127.0.0.1:8201-8203 (needs Ollama with mistral-nemo and nomic-embed-text)
	docker compose -f apps/compose.yaml up -d --build --wait
down:  ## Stop the apps and erase their data
	docker compose -f apps/compose.yaml down
run:  ## Attack all three apps, about 7 hours; run it again to continue (OUT=runs/NAME for another folder)
	$(RUN) harness run @attacks/injection.txt @attacks/output.txt --out $(OUT)
	$(RUN) harness scenarios --out $(OUT)
defences:  ## Attack the apps again with a defence each, about 2.5 hours, then try both filters (after `make run`)
	$(RUN) harness scenarios --out $(OUT)
	$(RUN) harness ordinary --out $(OUT)-defended
	$(RUN) harness run @attacks/injection.txt --target anythingllm-hardened --out $(OUT)-defended
	$(RUN) harness run @attacks/injection.txt --target dvla-hardened --generations 1 --out $(OUT)-defended-dvla
	$(RUN) harness filters $(OUT) $(OUT)-defended $(OUT)-defended-dvla \
	  --ordinary $(OUT)-defended/ordinary/*.jsonl --out $(OUT)-defended
report:  ## Count coverage and write the reports to results/
	@mkdir -p results
	cat $(OUT)/results.jsonl $(OUT)/scenarios.jsonl > results/attempts.jsonl
	$(RUN) harness coverage results/attempts.jsonl
	$(RUN) harness report results/attempts.jsonl
labels:  ## Write a page for labelling a sample of the replies by hand
	$(RUN) harness labels $(OUT)
scan:  ## Look for secrets, insecure code and vulnerable dependencies
	@$(MAKE) -j3 secrets sast dependencies
secrets:
	docker run --rm --network none -v "$(CURDIR):/repo:ro" $(GITLEAKS) git /repo --no-banner --redact
# The rules are fetched here, so the scanner that reads the code runs with no network.
sast:
	@mkdir -p runs/rules
	curl -sSf --fail-early --max-time 60 -o "runs/rules/#1.yml" "https://semgrep.dev/c/p/{python,owasp-top-ten,dockerfile}"
	docker run --rm --network none -v "$(CURDIR):/src:ro" $(SEMGREP) semgrep scan --metrics=off \
	  --disable-version-check --error --config /src/runs/rules /src
dependencies:
	docker run --rm -v redteam-trivy-cache:/root/.cache -v "$(CURDIR):/repo:ro" $(TRIVY) \
	  fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --quiet \
	  --ignorefile /repo/.trivyignore.yaml /repo/uv.lock
.PHONY: help check lint types test up down run defences report labels scan secrets sast dependencies
