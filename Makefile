DOCKER ?= docker
IMAGE_NAME ?= github-app
IMAGE_TAG ?= latest
IMAGE := $(IMAGE_NAME):$(IMAGE_TAG)

.PHONY: build test test-image test-renovate
build:
	$(DOCKER) build -t $(IMAGE) .
	$(MAKE) test-image

test:
	CGO_ENABLED=0 go test ./...

test-image:
	@set -eu; \
	grep -Eq '^FROM gcr.io/distroless/static-debian[0-9]+:nonroot(@sha256:[0-9a-f]+)?$$' Dockerfile; \
	user=$$($(DOCKER) image inspect --format '{{.Config.User}}' $(IMAGE)); \
	case "$$user" in 65532|65532:65532|nonroot|nonroot:nonroot) ;; *) echo "Unexpected user $$user"; exit 1;; esac; \
	dir=$$(mktemp -d); \
	id=$$($(DOCKER) create $(IMAGE)); \
	trap '$(DOCKER) rm "$$id" >/dev/null; rm -f "$$dir/image.tar" "$$dir/files" "$$dir/log"; rmdir "$$dir"' EXIT; \
	$(DOCKER) export -o "$$dir/image.tar" "$$id"; \
	tar -tf "$$dir/image.tar" > "$$dir/files"; \
	if grep -E '(^|/)(sh|bash|dash|ash|busybox)$$' "$$dir/files"; then echo "Unexpected shell"; exit 1; fi; \
	$(DOCKER) run --rm $(IMAGE) >"$$dir/log" 2>&1 && exit 1; \
	grep -q '"msg":"startup failed"' "$$dir/log"; \
	python3 -m json.tool "$$dir/log" >/dev/null

test-renovate:
	npx --yes --package renovate@45.53.0 renovate-config-validator --strict
