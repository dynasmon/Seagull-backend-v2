SHELL := /bin/bash
GO ?= go
MODULE := github.com/dynasmon/Seagull-backend-v2
DIST ?= dist
PKI ?= .local/pki
AUDIT_SIGNING ?= .local/audit-signing
STORE_PRINCIPALS ?= .local/store-principals
OBSERVABILITY ?= .local/observability
HOSTS ?= localhost,127.0.0.1
COMPOSE := docker compose -f deploy/compose.yaml
COMPOSE_TEST := docker compose -f deploy/compose.yaml -f deploy/compose.test.yaml
CHAOS ?= .local/chaos
COMPOSE_CHAOS := docker compose -p seagull-chaos -f $(CURDIR)/deploy/compose.yaml -f $(CURDIR)/deploy/compose.chaos.yaml
ALERT_RULES := $(sort $(filter-out %.test.yml prometheus.yml,$(notdir $(wildcard deploy/prometheus/*.yml))))
ALERT_TESTS := $(sort $(notdir $(wildcard deploy/prometheus/*.test.yml)))
STORE_COMPONENTS := event-writer detection-writer inventory-projector status-projector assessment-projector agent-finding-writer advisory-writer finding-writer vulnerability-matcher audit-writer query-api control-api
COMPONENTS := ingest-gateway control-api query-api analysis-engine event-writer detection-writer alert-writer inventory-projector status-projector fleet-judge agent-finding-writer assessment-projector advisory-importer advisory-writer finding-writer vulnerability-matcher audit-writer store-migrator backbone-migrator control-migrator
VERSION ?= dev
REVISION ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
REPOSITORY ?= dynasmon/Seagull-backend-v2
REGISTRY ?= ghcr.io/dynasmon/seagull-backend-v2
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
BUILDKIT := moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c
IMAGE_BUILDER ?= seagull-images
IMAGE_BUILD := docker buildx build --builder $(IMAGE_BUILDER) -f deploy/Dockerfile --platform linux/amd64 --provenance=false --sbom=false
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0
GOSEC := github.com/securego/gosec/v2/cmd/gosec@v2.30.0
SCANNER := SEAGULL_RUNTIME_USER="$$(id -u):$$(id -g)" $(COMPOSE_TEST) run --rm --no-deps grype
TEST_BROKERS ?= 127.0.0.1:19092
TEST_EVENT_STORE ?= 127.0.0.1:19000
TEST_ALERT_STORE ?= 127.0.0.1:15432
TEST_SECURED_BROKERS ?= 127.0.0.1:19093
CHAOS_BROKERS ?= 127.0.0.1:29092
CHAOS_LINKED_BROKERS ?= 127.0.0.1:29094
CHAOS_LINKED_LISTENER ?= 127.0.0.1:29093
CHAOS_SMALL_DISK_BROKERS ?= 127.0.0.1:29095
CHAOS_REPLICATED_BROKERS ?= 127.0.0.1:29096,127.0.0.1:29097,127.0.0.1:29098
CHAOS_EVENT_STORE ?= 127.0.0.1:29000
CHAOS_ALERT_STORE ?= 127.0.0.1:25432
CHAOS_PROFILES := --profile disk --profile replicated --profile agent
CHAOS_RUN ?=
CHAOS_SKIP ?=
CHAOS_SETTINGS = SEAGULL_CHAOS_BINARIES=$(CURDIR)/$(CHAOS)/bin \
	SEAGULL_CHAOS_LOGS=$(CURDIR)/$(CHAOS)/logs \
	SEAGULL_CHAOS_COMPOSE="$(COMPOSE_CHAOS)" \
	SEAGULL_CHAOS_BROKERS=$(CHAOS_BROKERS) \
	SEAGULL_CHAOS_LINKED_BROKERS=$(CHAOS_LINKED_BROKERS) \
	SEAGULL_CHAOS_LINKED_LISTENER=$(CHAOS_LINKED_LISTENER) \
	SEAGULL_CHAOS_SMALL_DISK_BROKERS=$(CHAOS_SMALL_DISK_BROKERS) \
	SEAGULL_CHAOS_REPLICATED_BROKERS=$(CHAOS_REPLICATED_BROKERS) \
	SEAGULL_CHAOS_EVENT_STORE=$(CHAOS_EVENT_STORE) \
	SEAGULL_CHAOS_ALERT_STORE=$(CHAOS_ALERT_STORE)
CHAOS_AGENT_REPOSITORY ?= https://github.com/dynasmon/Seagull-agent-v2
CHAOS_AGENT_COMMIT ?= ee95332498de21dac8d4baf7a3bcd7c90d6fedac
CHAOS_AGENT_HOST ?= container
CHAOS_AGENT := $(CHAOS)/agent
SOAK ?= .local/soak
COMPOSE_SOAK := docker compose -p seagull-soak -f $(CURDIR)/deploy/compose.yaml -f $(CURDIR)/deploy/compose.soak.yaml
SOAK_BROKERS ?= 127.0.0.1:39092
SOAK_EVENT_STORE ?= 127.0.0.1:39000
SOAK_ALERT_STORE ?= 127.0.0.1:35432
SOAK_DURATION ?= 3h
SOAK_RESULTS ?= $(CURDIR)/$(SOAK)/results
SOAK_SETTINGS = \
	SEAGULL_SOAK_COMPOSE="$(COMPOSE_SOAK)" \
	SEAGULL_SOAK_BROKERS=$(SOAK_BROKERS) \
	SEAGULL_SOAK_EVENT_STORE=$(SOAK_EVENT_STORE) \
	SEAGULL_SOAK_ALERT_STORE=$(SOAK_ALERT_STORE)
SOAK_REFERENCE_COMMIT ?= 64e8ad08bdae713c77f6d5c1dff627c2fae8d86d
SOAK_COMPARED_COMMIT ?=
SOAK_COMPARED_REVISION = $(or $(SOAK_COMPARED_COMMIT),$(REVISION))
SOAK_REFERENCE_BINARIES = $(CURDIR)/$(SOAK)/reference/$(SOAK_REFERENCE_COMMIT)
SOAK_COMPARED_BINARIES = $(CURDIR)/$(SOAK)/compared/$(or $(SOAK_COMPARED_COMMIT),bin)
SECURED_BACKBONE := .local/secured-backbone
COMPOSE_IMAGES := docker compose -p seagull-images -f $(CURDIR)/deploy/compose.yaml -f $(CURDIR)/deploy/compose.images.yaml

.PHONY: help fmt fmt-check vet mod-check lint test test-race test-integration \
        test-load test-chaos test-agent-chaos test-soak test-soak-compare test-alerts record-agent-answers record-starting-rules record-dashboards bench build image-builder images test-images scan-images \
        scan-infrastructure vulncheck gosec verify-tag check-protection dev-pki rotate-dev-pki dev-audit-key dev-store-principals up \
        observability upgrade-backbone down logs clean verify

help:
	@echo "fmt                 format the module"
	@echo "fmt-check           fail when the module is not formatted"
	@echo "vet                 run go vet over every build tag"
	@echo "mod-check           verify the dependency graph and checksums"
	@echo "lint                fmt-check and vet"
	@echo "test                run the unit, architecture and end-to-end suites"
	@echo "test-race           run the same suites under the race detector"
	@echo "test-integration    run the data plane suites against a live Redpanda, ClickHouse and PostgreSQL"
	@echo "test-load           run the ingest load scenarios against a live Redpanda"
	@echo "test-chaos          build every component, fill the broker's disk, kill and hang each of three brokers in turn and fail the broker, the stores, the processes, both deciders and the links between them under load, on a project of its own; CHAOS_RUN and CHAOS_SKIP pick its scenarios, as go test's -run and -skip"
	@echo "test-agent-chaos    install the agent of CHAOS_AGENT_COMMIT from its package in a privileged systemd container, kill it over and over while this commit's gateway hears nothing from the broker and then the broker dies, under that gateway and this commit's event writer, and count what the platform keeps of every event; CHAOS_AGENT_HOST=runner installs it on this host as root: use a disposable host"
	@echo "test-soak           build every component and run the data plane under the reference fleet of 1,000 agents for SOAK_DURATION (default 3h, the shortest run that judges growth; a release needs 24h), with its bursts and hourly outages, on a project of its own; judges growth, lag recovery and every event kept once, and writes the result under SOAK_RESULTS"
	@echo "test-soak-compare   build SOAK_REFERENCE_COMMIT and this tree (or SOAK_COMPARED_COMMIT) and run the reference fleet against each in turn, A B A B on fresh stores: what every process spends on an event, the p99 of an acknowledgement, how fast each reader drains once started again after six minutes stopped, and what each holds once drained; fails when both legs of the compared commit are worse past a declared share"
	@echo "test-alerts         check the scrape configuration and evaluate the operational alert rules against recorded series"
	@echo "record-agent-answers record every answer an agent reads into tests/e2e/testdata/agent"
	@echo "record-starting-rules record the shipped rule tree into cmd/control-api/testdata/starting"
	@echo "record-dashboards   draw every service's dashboard from docs/observability.md into deploy/grafana/dashboards/services"
	@echo "bench               run the hot-path benchmarks"
	@echo "build               build every component into $(DIST)"
	@echo "image-builder       start the pinned BuildKit the images are built in and have it fetch all they are built from; make images does it too"
	@echo "images              build the image of every component into $(DIST)/images, the same bytes on any machine, each with its bill of materials (SPDX), and list them by digest in images.json; removes its builder"
	@echo "test-images         run every image of $(DIST)/images as production runs it, against stores that take TLS and passwords alone, on a project of its own, and hold each to one checklist: its confinement, its listeners, what it refuses to start with, what it exports, what it is ready on, and a stop under load that ends in time and loses nothing"
	@echo "scan-images         refuse a built image holding a fixable high or critical vulnerability"
	@echo "scan-infrastructure report what is known of the images this project runs and builds on"
	@echo "dev-pki             mint development certificates into $(PKI) for HOSTS, keeping what still serves"
	@echo "rotate-dev-pki      mint new development authorities, which every enrolled agent stops trusting"
	@echo "dev-audit-key       generate the development key audit-writer seals the trail with into $(AUDIT_SIGNING), once"
	@echo "dev-store-principals generate one store password per component into $(STORE_PRINCIPALS), once"
	@echo "up                  start the local stack"
	@echo "observability       start Prometheus and Grafana beside it, with an admin password generated into $(OBSERVABILITY) once"
	@echo "upgrade-backbone    stop the local stack and walk its backbone volume up every Redpanda release it missed"
	@echo "down                stop the local stack and drop its volumes"
	@echo "vulncheck           refuse a known vulnerability in any package this module links"
	@echo "gosec               refuse what the static security rules find"
	@echo "verify-tag          refuse TAG unless a signer main names signed it"
	@echo "check-protection    compare the rules GitHub enforces on main with the ones declared here"
	@echo "verify              the full gate: lint, mod-check, tests"

fmt:
	$(GO) fmt ./...

fmt-check:
	@out="$$(gofmt -l cmd internal tests tools)"; \
	if [ -n "$$out" ]; then echo "unformatted files:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...
	$(GO) vet -tags integration ./tests/...
	$(GO) vet -tags load ./tests/...
	$(GO) vet -tags chaos ./tests/...
	$(GO) vet -tags soak ./tests/...
	$(GO) vet -tags images ./tests/...

mod-check:
	$(GO) mod verify
	@tmp="$$(mktemp -d)"; cp go.mod go.sum "$$tmp/"; status=0; \
	$(GO) mod tidy || status=1; \
	diff -u "$$tmp/go.mod" go.mod || status=1; \
	diff -u "$$tmp/go.sum" go.sum || status=1; \
	cp "$$tmp/go.mod" go.mod; cp "$$tmp/go.sum" go.sum; rm -rf "$$tmp"; exit "$$status"

lint: fmt-check vet

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./internal/... ./tests/...

test-integration:
	@mkdir -p $(SECURED_BACKBONE) && chmod 700 $(SECURED_BACKBONE)
	@[ -s $(SECURED_BACKBONE)/administrator ] || \
	  (umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $(SECURED_BACKBONE)/administrator)
	SEAGULL_TEST_SECURED_PASSWORD="$$(cat $(SECURED_BACKBONE)/administrator)" \
	  $(COMPOSE_TEST) up -d --wait redpanda clickhouse postgres redpanda-secured
	$(COMPOSE_TEST) exec -T redpanda-secured cat /tmp/tls/authority.pem > $(SECURED_BACKBONE)/authority.pem
	SEAGULL_TEST_BROKERS=$(TEST_BROKERS) \
	SEAGULL_TEST_EVENT_STORE=$(TEST_EVENT_STORE) \
	SEAGULL_TEST_ALERT_STORE=$(TEST_ALERT_STORE) \
	SEAGULL_TEST_SECURED_BROKERS=$(TEST_SECURED_BROKERS) \
	SEAGULL_TEST_SECURED_AUTHORITY=$(CURDIR)/$(SECURED_BACKBONE)/authority.pem \
	SEAGULL_TEST_SECURED_PASSWORD_FILE=$(CURDIR)/$(SECURED_BACKBONE)/administrator \
	  $(GO) test -tags integration -count=1 ./tests/integration/...

test-load:
	$(COMPOSE_TEST) up -d --wait redpanda
	SEAGULL_TEST_BROKERS=$(TEST_BROKERS) \
	SEAGULL_TEST_BROKER_STOP="$(COMPOSE_TEST) stop redpanda" \
	SEAGULL_TEST_BROKER_START="$(COMPOSE_TEST) start redpanda" \
	  $(GO) test -tags load -count=1 -timeout 20m -v ./tests/load/...

test-chaos:
	$(MAKE) build DIST=$(CHAOS)/bin
	$(COMPOSE_CHAOS) $(CHAOS_PROFILES) down --volumes --remove-orphans
	$(COMPOSE_CHAOS) up -d --wait redpanda clickhouse postgres
	$(CHAOS_SETTINGS) \
	  $(GO) test -tags chaos -count=1 -timeout 60m -v -run '$(CHAOS_RUN)' -skip '$(CHAOS_SKIP)' ./tests/chaos/...

test-agent-chaos:
	rm -rf $(CHAOS_AGENT)
	git init --quiet $(CHAOS_AGENT)/source
	git -C $(CHAOS_AGENT)/source fetch --quiet --depth 1 $(CHAOS_AGENT_REPOSITORY) $(CHAOS_AGENT_COMMIT)
	git -C $(CHAOS_AGENT)/source -c advice.detachedHead=false checkout --quiet FETCH_HEAD
	test "$$(git -C $(CHAOS_AGENT)/source rev-parse HEAD)" = "$(CHAOS_AGENT_COMMIT)"
	$(MAKE) -C $(CHAOS_AGENT)/source package DIST=$(CURDIR)/$(CHAOS_AGENT)/dist
	mkdir -p $(CHAOS_AGENT)/gate
	cp $(CHAOS_AGENT)/dist/deb/*.deb $(CHAOS_AGENT)/gate/
	cd $(CHAOS_AGENT)/source && GOWORK=off CGO_ENABLED=0 $(GO) test -c -o $(CURDIR)/$(CHAOS_AGENT)/gate/native.test ./tests/native
	$(MAKE) build DIST=$(CHAOS)/bin
	$(COMPOSE_CHAOS) $(CHAOS_PROFILES) down --volumes --remove-orphans
	$(if $(filter container,$(CHAOS_AGENT_HOST)),$(COMPOSE_CHAOS) build agent-host)
	$(COMPOSE_CHAOS) up -d --wait redpanda clickhouse postgres
	$(CHAOS_SETTINGS) \
	SEAGULL_CHAOS_AGENT_GATE=$(CURDIR)/$(CHAOS_AGENT)/gate \
	SEAGULL_CHAOS_AGENT_HOST=$(CHAOS_AGENT_HOST) \
	SEAGULL_CHAOS_AGENT_COMMIT=$(CHAOS_AGENT_COMMIT) \
	SEAGULL_CHAOS_AGENT_EVIDENCE=$(CURDIR)/$(CHAOS_AGENT)/evidence \
	SEAGULL_CHAOS_COMMIT=$(REVISION) \
	  $(GO) test -tags chaos -count=1 -timeout 30m -v \
	  -run '^TestEveryEventAnInstalledAgentDeliversThroughItsKillsAndABrokerOutageIsKeptOnce$$' ./tests/chaos/...

test-soak:
	$(MAKE) build DIST=$(SOAK)/bin
	$(COMPOSE_SOAK) down --volumes --remove-orphans
	$(COMPOSE_SOAK) up -d --wait redpanda clickhouse postgres
	$(SOAK_SETTINGS) \
	SEAGULL_SOAK_BINARIES=$(CURDIR)/$(SOAK)/bin \
	SEAGULL_SOAK_LOGS=$(CURDIR)/$(SOAK)/logs \
	SEAGULL_SOAK_DURATION=$(SOAK_DURATION) \
	SEAGULL_SOAK_RESULTS=$(SOAK_RESULTS) \
	SEAGULL_SOAK_COMMIT=$(REVISION) \
	  $(GO) test -tags soak -count=1 -timeout 0 -v ./tests/soak/...

define soak-executables
mkdir -p $(SOAK)/$(1)
git worktree remove --force $(SOAK)/$(1)/source 2>/dev/null || true
git worktree prune
git worktree add --quiet --detach $(SOAK)/$(1)/source $(2)
$(MAKE) -C $(SOAK)/$(1)/source build DIST=$(CURDIR)/$(SOAK)/$(1)/$(2) REVISION=$(2)
git worktree remove --force $(SOAK)/$(1)/source
endef

test-soak-compare:
	$(call soak-executables,reference,$(SOAK_REFERENCE_COMMIT))
	$(if $(SOAK_COMPARED_COMMIT),$(call soak-executables,compared,$(SOAK_COMPARED_COMMIT)))
	$(if $(SOAK_COMPARED_COMMIT),,$(MAKE) build DIST=$(SOAK_COMPARED_BINARIES))
	comparison=$(SOAK_RESULTS)/$$(date -u +%Y%m%dT%H%M%SZ)-compare-$$(echo $(SOAK_COMPARED_REVISION) | cut -c1-12); \
	for leg in A1 B1 A2 B2; do \
	  case $$leg in A*) binaries=$(SOAK_REFERENCE_BINARIES) commit=$(SOAK_REFERENCE_COMMIT) ;; *) binaries=$(SOAK_COMPARED_BINARIES) commit=$(SOAK_COMPARED_REVISION) ;; esac; \
	  $(COMPOSE_SOAK) down --volumes --remove-orphans && \
	  $(COMPOSE_SOAK) up -d --wait redpanda clickhouse postgres && \
	  $(SOAK_SETTINGS) \
	  SEAGULL_SOAK_BINARIES=$$binaries \
	  SEAGULL_SOAK_LOGS=$(CURDIR)/$(SOAK)/logs/$$leg \
	  SEAGULL_SOAK_RESULTS=$$comparison \
	  SEAGULL_SOAK_COMMIT=$$commit \
	  SEAGULL_SOAK_LEG=$$leg \
	    $(GO) test -tags soak -count=1 -timeout 0 -v -run '^TestALegMeasuresWhatEachProcessSpendsAndHowFastEachReaderDrains$$' ./tests/soak/... || exit 1; \
	done; \
	SEAGULL_SOAK_COMPARISON=$$comparison \
	SEAGULL_SOAK_REFERENCE=$(SOAK_REFERENCE_COMMIT) \
	SEAGULL_SOAK_COMPARED=$(SOAK_COMPARED_REVISION) \
	  $(GO) test -tags soak -count=1 -v -run '^(TestADrainsRateIsTheSlopeOfWhatItCommittedOverEveryLook|TestAComparisonCallsAMetricWorseOnlyWhenBothComparedLegsArePastItsBound|TestTheComparedCommitIsNoWorseThanItsReferenceOnBothLegs)$$' ./tests/soak/...

test-alerts:
	$(COMPOSE_TEST) run --rm --no-deps promtool check config prometheus.yml
	$(COMPOSE_TEST) run --rm --no-deps promtool check rules $(ALERT_RULES)
	$(COMPOSE_TEST) run --rm --no-deps promtool test rules $(ALERT_TESTS)

record-agent-answers:
	SEAGULL_RECORD_AGENT_ANSWERS=$(CURDIR)/tests/e2e/testdata/agent/protocol-1 \
	  $(GO) test -count=1 -run '^TestTheAnswersAnAgentReadsAreTheOnesRecorded$$' ./tests/e2e/

record-starting-rules:
	SEAGULL_RECORD_STARTING_RULES=$(CURDIR)/cmd/control-api/testdata/starting \
	  $(GO) test -count=1 -run '^TestTheShippedRulesArePublishableOverEveryTreeShippedBefore$$' ./cmd/control-api/

record-dashboards:
	SEAGULL_RECORD_DASHBOARDS=$(CURDIR)/deploy/grafana/dashboards/services \
	  $(GO) test -count=1 -run '^TestTheServiceDashboardsAreTheOnesTheContractDraws$$' ./tests/architecture/

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./internal/...

build:
	@mkdir -p $(DIST)
	@for component in $(COMPONENTS); do \
	  echo "building $$component"; \
	  CGO_ENABLED=0 $(GO) build -trimpath \
	    -ldflags "-s -w -X $(MODULE)/internal/platform/buildinfo.version=$(VERSION) -X $(MODULE)/internal/platform/buildinfo.revision=$(REVISION)" \
	    -o $(DIST)/$$component ./cmd/$$component || exit 1; \
	done

image-builder:
	@docker buildx inspect $(IMAGE_BUILDER) 2> /dev/null | grep -qF '$(BUILDKIT)' || { \
	  docker buildx rm $(IMAGE_BUILDER) > /dev/null 2>&1; \
	  docker buildx create --name $(IMAGE_BUILDER) --driver docker-container --driver-opt image=$(BUILDKIT) --bootstrap; }
	$(IMAGE_BUILD) --target modules .

images: image-builder
	@mkdir -p $(DIST)/images
	@trap 'docker buildx rm $(IMAGE_BUILDER)' EXIT; \
	for component in $(COMPONENTS); do \
	  echo "building the image of $$component"; \
	  SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(IMAGE_BUILD) \
	    --build-arg COMPONENT=$$component \
	    --build-arg VERSION=$(VERSION) \
	    --build-arg REVISION=$(REVISION) \
	    --output type=oci,dest=$(DIST)/images/$$component.tar,rewrite-timestamp=true . || exit 1; \
	done
	$(GO) run ./tools/imagesbom -images $(DIST)/images -registry $(REGISTRY) $(COMPONENTS)

test-images:
	SEAGULL_IMAGES_ARCHIVES=$(abspath $(DIST)/images) \
	SEAGULL_IMAGES_COMPOSE="$(COMPOSE_IMAGES)" \
	SEAGULL_IMAGES_DIRECTORY=$(CURDIR)/.local/images \
	  $(GO) test -tags images -count=1 -timeout 25m -v ./tests/images/...

scan-images:
	@mkdir -p $(DIST)/images $(DIST)/grype
	@for component in $(COMPONENTS); do \
	  echo "scanning $$component"; \
	  $(SCANNER) oci-archive:/images/$$component.tar --fail-on high --only-fixed || exit 1; \
	done

scan-infrastructure:
	@mkdir -p $(DIST)/images $(DIST)/grype
	@for image in $$( ($(COMPOSE_TEST) --profile alerts --profile observability --profile scan config --images | grep '@sha256:'; \
	  sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]*\).*/\1/p' deploy/Dockerfile; echo $(BUILDKIT)) | sort -u); do \
	  echo "scanning $$image"; \
	  $(SCANNER) registry:$$image --only-fixed || exit 1; \
	done

vulncheck:
	$(GO) run $(GOVULNCHECK) -scan package ./...

gosec:
	$(GO) run $(GOSEC) -quiet -conf .gosec.json -exclude=G115 ./...

verify-tag:
	@test -n "$(TAG)" || { echo "name the tag: make verify-tag TAG=v1.2.3"; exit 1; }
	@mkdir -p $(DIST)
	@git show origin/main:.github/allowed_signers > $(DIST)/allowed_signers
	@git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=$(DIST)/allowed_signers -c gpg.minTrustLevel=fully \
	  verify-tag "$(TAG)"

check-protection:
	@summary='{rules: (map(.type) | unique), checks: ([.[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context] | sort)}'; \
	declared="$$(jq -c ".rules | $$summary" .github/rulesets/main.json)"; \
	enforced="$$(gh api repos/$(REPOSITORY)/rules/branches/main | jq -c "$$summary")"; \
	if [ "$$declared" != "$$enforced" ]; then \
	  echo "main is declared as $$declared"; echo "and enforced as   $$enforced"; exit 1; \
	fi; echo "main is enforced as declared"

dev-pki:
	$(GO) run ./tools/devpki -directory $(PKI) -hosts $(HOSTS)

rotate-dev-pki:
	$(GO) run ./tools/devpki -directory $(PKI) -hosts $(HOSTS) -rotate

dev-audit-key:
	@mkdir -p $(AUDIT_SIGNING) && chmod 700 $(AUDIT_SIGNING)
	@[ -s $(AUDIT_SIGNING)/signing-key.pem ] || \
	  (umask 077 && openssl genpkey -algorithm ed25519 -out $(AUDIT_SIGNING)/signing-key.pem)
	@openssl pkey -in $(AUDIT_SIGNING)/signing-key.pem -pubout -out $(AUDIT_SIGNING)/public-key.pem
	@echo "audit signing key   $(AUDIT_SIGNING)/signing-key.pem (public half $(AUDIT_SIGNING)/public-key.pem)"

dev-store-principals:
	@mkdir -p $(STORE_PRINCIPALS) && chmod 700 $(STORE_PRINCIPALS)
	@for component in $(STORE_COMPONENTS); do \
	  [ -s $(STORE_PRINCIPALS)/$$component ] || \
	    (umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $(STORE_PRINCIPALS)/$$component) || exit 1; \
	done
	@echo "store principals    $(STORE_PRINCIPALS), one password for each of the $(words $(STORE_COMPONENTS)) components that reach the store"

up: dev-pki dev-audit-key dev-store-principals
	@mkdir -p .local/signing
	SEAGULL_REVISION=$(REVISION) SEAGULL_RUNTIME_USER="$$(id -u):$$(id -g)" $(COMPOSE) up -d --build

observability:
	@mkdir -p $(OBSERVABILITY) && chmod 700 $(OBSERVABILITY)
	@[ -s $(OBSERVABILITY)/grafana-admin ] || \
	  (umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > $(OBSERVABILITY)/grafana-admin)
	SEAGULL_RUNTIME_USER="$$(id -u):$$(id -g)" $(COMPOSE) --profile observability up -d prometheus grafana
	@echo "grafana admin       the password is in $(OBSERVABILITY)/grafana-admin"

upgrade-backbone:
	$(COMPOSE) stop
	deploy/upgrade-backbone.sh

down:
	$(COMPOSE) --profile observability down --volumes --remove-orphans

logs:
	$(COMPOSE) logs -f

clean:
	rm -rf $(DIST)

verify: lint mod-check test test-race
