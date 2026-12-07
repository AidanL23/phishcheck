# syntax=docker/dockerfile:1

# Must match the `go` line in go.mod exactly. GOTOOLCHAIN=local (below) turns a
# mismatch into a build error instead of a silent toolchain download.
ARG GO_VERSION=1.27.3

# ---- build: compiles both binaries; this stage is never shipped ----
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
# CGO_ENABLED=0 makes static binaries, which is what lets the final image have no libc.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local

# Dependencies first: this layer stays cached until go.mod or go.sum changes,
# so a code edit doesn't re-download every module.
COPY go.mod go.sum ./
RUN go mod download

# Only what .dockerignore lets through: go.mod, go.sum, cmd/, internal/, gen/.
COPY . .

# -trimpath strips /src paths from the binaries; -s -w drops debug symbols to shrink them.
# The cache mount keeps Go's build cache between builds, so a rebuild only recompiles what changed.
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api && \
    go build -trimpath -ldflags="-s -w" -o /out/worker ./cmd/worker

# ---- api: the gRPC server ----
# distroless/static contains only CA certs, tzdata and /etc/passwd: no shell and no
# package manager, so a crafted email that exploited the process would have nothing to run.
FROM gcr.io/distroless/static-debian13:nonroot AS api
COPY --from=build /out/api /api
# The :nonroot tag already runs as 65532. Writing it as a number lets a runtime
# (e.g. Kubernetes runAsNonRoot) verify the user is not root without reading /etc/passwd.
USER 65532:65532
EXPOSE 50051
# Exec form makes the binary PID 1, so it receives SIGTERM directly and drains cleanly.
ENTRYPOINT ["/api"]

# ---- worker: pulls jobs from Redis and writes reports ----
FROM gcr.io/distroless/static-debian13:nonroot AS worker
COPY --from=build /out/worker /worker
USER 65532:65532
# No EXPOSE: the worker only connects out to Redis and DNS; it never listens.
# DNS works with no libc because the Go resolver reads Docker's /etc/resolv.conf.
ENTRYPOINT ["/worker"]