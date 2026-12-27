DOCKER ?= docker
IMAGE ?= gcm-android-ndk:r27d
ANDROID_API ?= 30
ANDROID_ABIS ?= arm64-v8a x86_64
JOBS ?= $(shell nproc 2>/dev/null || echo 4)
REPO_ROOT := $(abspath $(CURDIR)/..)

.PHONY: all clean helper image tools verify

all: tools verify

image:
	$(DOCKER) build -t $(IMAGE) -f $(CURDIR)/Dockerfile.ndk $(CURDIR)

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

clean:
	rm -rf $(CURDIR)/out
