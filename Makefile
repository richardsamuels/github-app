DOCKER ?= docker
IMAGE_NAME ?= github-app
IMAGE_TAG ?= latest
IMAGE := $(IMAGE_NAME):$(IMAGE_TAG)

.PHONY: build test
build:
	$(DOCKER) build -t $(IMAGE) .

test:
	CGO_ENABLED=0 go test ./...
