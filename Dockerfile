FROM golang:1.27.5-alpine AS builder

WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download

COPY *.go config.example.toml ./
RUN go test ./... && go build -trimpath -ldflags="-s -w" -o /github-app .

FROM gcr.io/distroless/static-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/richardsamuels/github-app"
COPY --from=builder /github-app /github-app
EXPOSE 8080
ENTRYPOINT ["/github-app"]
