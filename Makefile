.PHONY: all check run l4re-build check-linux musl check-runtime
all:
	bash tools/build.sh
l4re-build:
	bash tools/l4re-hello.sh build
check:
	bash tools/l4re-capcomp.sh check
run:
	bash tools/l4re-capcomp.sh run
check-runtime:
	L4RE_CASE=module bash tools/l4re-capcomp.sh check
check-linux: check-mappings check-snapshots check-object-locks
	@set -e; for t in all exec busybox sqlite shell dash; do \
		echo "== $$t =="; L4RE_CASE=$$t bash tools/l4re-capcomp.sh check; \
	done
musl:
	bash tools/musl.sh

.PHONY: check-scan
check-scan: all
	$(CC) -std=c11 -O2 -Ilinux -Ibuild/zydis/include -Ibuild/zydis/src \
		-Ibuild/zydis/dependencies/zycore/include -DZYDIS_STATIC_BUILD -DZYAN_STATIC_BUILD \
		-DZYDIS_MINIMAL_MODE -DZYDIS_DISABLE_ENCODER -DZYDIS_DISABLE_FORMATTER \
		tests/scan.c linux/scan.c linux/elf_image.c $(addprefix build/zydis/src/,Decoder.c DecoderData.c SharedData.c Register.c) \
		-o build/check-scan
	build/check-scan

.PHONY: check-mappings
check-mappings:
	mkdir -p build
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Werror -Ilinux tests/mapping-layout.cc -o build/check-mappings
	build/check-mappings

.PHONY: check-snapshots
check-snapshots:
	mkdir -p build
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Werror -pthread -Ilinux tests/process-snapshot.cc linux/syscalls/process_snapshot.cc -o build/check-snapshots
	build/check-snapshots

.PHONY: check-scheduler
check-scheduler:
	mkdir -p build
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Werror -Ischeduler tests/scheduler-policy.cc -o build/check-scheduler
	build/check-scheduler

.PHONY: check-pool
check-pool:
	L4RE_CASE=pool L4RE_CPUS=6 bash tools/l4re-capcomp.sh check

.PHONY: check-migration
check-migration: check-scheduler
	L4RE_CASE=migration bash tools/l4re-capcomp.sh check

.PHONY: check-object-locks
check-object-locks:
	mkdir -p build
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Werror -pthread -Ilinux tests/shared-object-lock.cc -o build/check-object-locks
	build/check-object-locks
