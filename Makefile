.DEFAULT_GOAL := check
export CARGO_TARGET_DIR := $(HOME)/construction_side/kee/target

.PHONY: check install build test lint fmt run install-local release release-push package publish

check: lint test

install:
	cargo fetch --locked

build:
	python3 tools/delivery.py build

test:
	cargo test --locked
	python3 -m unittest discover -s tests -p 'test_*.py'

lint:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	git diff --check

fmt:
	cargo fmt --all

run:
	cargo run --locked -- add $(if $(SCOPE),--scope $(SCOPE))

install-local: build
	python3 tools/delivery.py install $(if $(INSTALL_DIR),--dir "$(INSTALL_DIR)") $(if $(NO_PATH_UPDATE),--no-path-update)

release:
	python3 tools/release.py

release-push:
	python3 tools/release.py push

package: build
	python3 tools/delivery.py package

publish: build
	python3 tools/delivery.py publish

.PHONY: vibe-kernel-path vibe-kernel-set vibe-pull

vibe-kernel-path:
	@test -f .vibe/KERNEL_SOURCE || { echo "Missing .vibe/KERNEL_SOURCE. Run: make vibe-kernel-set" >&2; exit 1; }
	@sed -n '1p' .vibe/KERNEL_SOURCE

vibe-kernel-set:
	@mkdir -p .vibe; \
	if [ -n "$(KERNEL)" ]; then kernel_root="$(KERNEL)"; else printf "Kernel path: "; read -r kernel_root; fi; \
	case "$$kernel_root" in /*) ;; *) echo "ERROR: kernel path must be absolute." >&2; exit 1;; esac; \
	test -f "$$kernel_root/tools/vibe-pull" || { echo "ERROR: invalid kernel path: $$kernel_root" >&2; exit 1; }; \
	printf "%s\n" "$$kernel_root" > .vibe/KERNEL_SOURCE

vibe-pull:
	@test -f .vibe/KERNEL_SOURCE || { echo "Missing .vibe/KERNEL_SOURCE. Run: make vibe-kernel-set" >&2; exit 1; }
	@kernel_root="$$(sed -n '1p' .vibe/KERNEL_SOURCE)"; \
	python3 "$$kernel_root/tools/vibe-pull" .

# VIBE:KERNEL_MAKE_START

.PHONY: vibe-propose

vibe-propose:
	@test -f .vibe/KERNEL_SOURCE || { echo "Missing .vibe/KERNEL_SOURCE. Run: make vibe-kernel-set" >&2; exit 1; }
	@kernel_root="$$(sed -n '1p' .vibe/KERNEL_SOURCE)"; \
	test -f "$$kernel_root/tools/vibe-propose" || { echo "Missing $$kernel_root/tools/vibe-propose. Update the kernel source first." >&2; exit 1; }; \
	python3 "$$kernel_root/tools/vibe-propose" .

# VIBE:KERNEL_MAKE_END
