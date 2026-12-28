CC ?= gcc
DOCKER ?= docker
MANIFEST := $(CURDIR)/deps.manifest
NDK_VER := $(shell awk -F= '$$1=="NDK_VER"{print $$2; exit}' $(MANIFEST))
NDK_SHA256 := $(shell awk -F= '$$1=="NDK_SHA256"{print $$2; exit}' $(MANIFEST))
IMAGE ?= gcm-android-ndk:$(NDK_VER)
ANDROID_API ?= $(shell awk -F= '$$1=="ANDROID_API"{print $$2; exit}' $(MANIFEST))
ANDROID_ABIS ?= arm64-v8a x86_64
JOBS ?= $(shell nproc 2>/dev/null || echo 4)
WERROR ?= 1
REPO_ROOT := $(abspath $(CURDIR)/..)

HOST_OUT_DIR := $(CURDIR)/out/host
HOST_HELPER_BIN := $(HOST_OUT_DIR)/gcm-android-helper
HOST_HELPER_ASAN := $(HOST_OUT_DIR)/gcm-android-helper-asan
HOST_MOCK_BINDER := $(HOST_OUT_DIR)/libbinder_ndk.so
HOST_TEST_BIN := $(HOST_OUT_DIR)/test_gcm_android_helper_asan

HOST_WERROR :=
ifneq ($(WERROR),0)
HOST_WERROR := -Werror
endif

HOST_CFLAGS := -std=c11 -O2 -Wall -Wextra $(HOST_WERROR) \
	-ffunction-sections -fdata-sections \
	-D_FORTIFY_SOURCE=2 -fPIE -fstack-protector-strong
HOST_LDFLAGS := -pie -Wl,-z,now -Wl,-z,relro -Wl,--gc-sections
HOST_SAN_CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror \
	-fsanitize=address,undefined -fno-omit-frame-pointer \
	-fno-sanitize-recover=all

.PHONY: all clean clean-host helper host-helper image test-helper tools verify

all: tools verify

image:
	$(DOCKER) build \
		--build-arg NDK_VER="$(NDK_VER)" \
		--build-arg NDK_SHA256="$(NDK_SHA256)" \
		-t $(IMAGE) -f $(CURDIR)/Dockerfile.ndk $(CURDIR)

tools: image
	ANDROID_API="$(ANDROID_API)" ANDROID_ABIS="$(ANDROID_ABIS)" \
		DOCKER="$(DOCKER)" GCM_NDK_IMAGE="$(IMAGE)" JOBS="$(JOBS)" \
		$(CURDIR)/build_tools.sh --no-build-image

helper: image
	ANDROID_API="$(ANDROID_API)" ANDROID_ABIS="$(ANDROID_ABIS)" \
		DOCKER="$(DOCKER)" GCM_NDK_IMAGE="$(IMAGE)" JOBS="$(JOBS)" \
		$(CURDIR)/build_tools.sh --helper-only --no-build-image

verify:
	$(CURDIR)/build_tools.sh --verify-only

$(HOST_OUT_DIR):
	mkdir -p $(HOST_OUT_DIR)

$(HOST_HELPER_BIN): $(CURDIR)/src/gcm_android_helper.c | $(HOST_OUT_DIR)
	$(CC) $(HOST_CFLAGS) $(HOST_LDFLAGS) $< -ldl -o $@

$(HOST_HELPER_ASAN): $(CURDIR)/src/gcm_android_helper.c | $(HOST_OUT_DIR)
	$(CC) $(HOST_SAN_CFLAGS) $< -ldl -o $@

$(HOST_MOCK_BINDER): $(CURDIR)/tests/mock_libbinder_ndk.c | $(HOST_OUT_DIR)
	$(CC) -std=c11 -O1 -g -Wall -Wextra -Werror -fPIC -shared $< -o $@

$(HOST_TEST_BIN): $(CURDIR)/tests/test_gcm_android_helper.c \
	$(CURDIR)/src/gcm_android_helper.c | $(HOST_OUT_DIR)
	$(CC) $(HOST_SAN_CFLAGS) -DGCM_ANDROID_HELPER_TEST $< -ldl -o $@

host-helper: $(HOST_HELPER_BIN)

test-helper: $(HOST_TEST_BIN) $(HOST_HELPER_ASAN) $(HOST_MOCK_BINDER)
	LD_LIBRARY_PATH="$(HOST_OUT_DIR)" $(HOST_TEST_BIN) $(HOST_HELPER_ASAN)

clean-host:
	rm -rf $(HOST_OUT_DIR)

clean:
	rm -rf $(CURDIR)/out
