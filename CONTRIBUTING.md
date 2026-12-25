# Contributing

Start a branch from the latest master. Format Go changes with `gofmt`. Run `make test`, `go vet ./...` and `go test -race ./...`. Run `make build` to verify the container.

Use a Conventional Commit title and follow the [PR template](.github/pull_request_template.md). Squash and merge using the title and description. On master, semantic-release reads the squash commits to determine the next version.
