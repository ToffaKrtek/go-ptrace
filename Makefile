.PHONY: build test example scenarios scenarios-docker scenarios-all clean

BUILD_DIR := bin
EXAMPLE_DIR := examples/hooklib
SCENARIOS_DIR := examples/scenarios

# 04 runs first: it needs no ptrace privilege. The rest are ordered by ascending complexity.
SCENARIO_ORDER := 04-diagnostics 01-basic-injection 02-multithreaded 03-stopped-target 05-monitor-loop

# Client-facing scenarios that are verified in Docker (they need a realistic service and a
# known glibc/gcc/python3 image, and the container is what grants CAP_SYS_PTRACE).
DOCKER_SCENARIO_ORDER := 06-live-service 07-sigpipe-hotfix

build:
	@echo "Building go-ptrace..."
	go build -o $(BUILD_DIR)/go-ptrace ./cmd/cli/
	@echo "Built $(BUILD_DIR)/go-ptrace"

test:
	@echo "Running tests..."
	go test -v ./...

example:
	@echo "Building hooklib.so..."
	gcc -shared -fPIC -o $(EXAMPLE_DIR)/hooklib.so $(EXAMPLE_DIR)/hooklib.c
	@echo "Built $(EXAMPLE_DIR)/hooklib.so"

# Run the local scenarios. Each run.sh raises ptrace capability itself (unshare -Ur, else sudo),
# so no Docker is involved; 04 runs first because it needs no privilege at all.
scenarios: build
	@for d in $(SCENARIO_ORDER); do \
		echo "=== scenario $$d ==="; \
		bash $(SCENARIOS_DIR)/$$d/run.sh || exit 1; \
	done
	@echo "All local scenarios passed"

# Run the client-facing scenarios, which are verified inside the scenario container: the image
# pins a known glibc/gcc/python3 and `docker run` grants CAP_SYS_PTRACE.
scenarios-docker: build
	@for d in $(DOCKER_SCENARIO_ORDER); do \
		echo "=== scenario $$d (docker) ==="; \
		bash $(SCENARIOS_DIR)/$$d/run.sh || exit 1; \
	done
	@echo "All Docker-verified scenarios passed"

scenarios-all: scenarios scenarios-docker

clean:
	@echo "Cleaning..."
	rm -rf $(BUILD_DIR)
	rm -f $(EXAMPLE_DIR)/hooklib.so
	rm -f /tmp/go-ptrace-hook.log
	rm -rf $(SCENARIOS_DIR)/*/.build
	rm -f /tmp/go-ptrace-watch.log /tmp/go-ptrace-threadmap.log /tmp/go-ptrace-marker.log \
		/tmp/go-ptrace-monitor.log /tmp/go-ptrace-healthprobe.log
	rm -rf /tmp/go-ptrace-scenario06
	@echo "Cleaned"
