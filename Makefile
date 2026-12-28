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
check-linux:
	@set -e; for t in all exec busybox sqlite shell dash; do \
		echo "== $$t =="; L4RE_CASE=$$t bash tools/l4re-capcomp.sh check; \
	done
musl:
	bash tools/musl.sh
