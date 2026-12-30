.PHONY: lint test-pg-migration validate-nix test-nix fmt-nix check

NIXPKGS_REV := f7a2e428f5d71c47a5a938a3c5ad7138bb291093
NIX_FLAGS := --extra-experimental-features 'nix-command flakes'
SCRIPTS := scripts/discovery/discover-truenas.sh \
	scripts/bootstrap-nas.sh \
	scripts/render-machine-values.sh \
	scripts/pg-migration/common.sh \
	scripts/pg-migration/pg-inspect.sh \
	scripts/pg-migration/pg-export.sh \
	scripts/pg-migration/pg-restore.sh \
	scripts/pg-migration/pg-verify.sh \
	scripts/temp-ec2-sulion/start-sulion-ec2.sh \
	tests/test-pg-migration.sh

lint:
	@for f in $(SCRIPTS); do bash -n "$$f"; done
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -x -P SCRIPTDIR $(SCRIPTS); \
	elif command -v nix >/dev/null 2>&1; then \
		nix $(NIX_FLAGS) run github:NixOS/nixpkgs/$(NIXPKGS_REV)#shellcheck -- -x -P SCRIPTDIR $(SCRIPTS); \
	else \
		echo "shellcheck not found (syntax check passed)" >&2; \
	fi

test-pg-migration:
	./tests/test-pg-migration.sh

validate-nix:
	nix $(NIX_FLAGS) flake check --no-build --print-build-logs
	nix $(NIX_FLAGS) build .#checks.x86_64-linux.site-validation --no-link

test-nix:
	nix $(NIX_FLAGS) build .#checks.x86_64-linux.nas-vm --no-link --print-build-logs

fmt-nix:
	nix $(NIX_FLAGS) fmt

check: lint validate-nix test-pg-migration
