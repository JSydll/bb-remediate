CONTAINER_RUNTIME ?= docker
BB_REMEDIATE_VERSION := $(shell sed -n 's/^__version__ = "\([^"]*\)"/\1/p' src/bb_remediate/_version.py)
VULNSCOUT_IMAGE := bb-remediate-vulnscout:$(BB_REMEDIATE_VERSION)

.PHONY: vulnscout-image
vulnscout-image:
	test -n "$(BB_REMEDIATE_VERSION)"
	$(CONTAINER_RUNTIME) build \
		--build-arg BB_REMEDIATE_VERSION=$(BB_REMEDIATE_VERSION) \
		--tag $(VULNSCOUT_IMAGE) \
		docker/vulnscout
