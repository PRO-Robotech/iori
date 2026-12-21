# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0

FROM docker.io/library/golang:1.26.12-bookworm@sha256:a446c5af8caa4baa7ca94c57ed5c790ad749df3e5795c2fbf429c54c6488655a AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
COPY go.mod go.sum ./
RUN ["go", "mod", "download"]
COPY *.go ./
COPY migrations/ ./migrations/
RUN --network=none ["go", "build", "-buildvcs=false", "-mod=readonly", "-trimpath", "-ldflags=-buildid=", "-o", "/iori-notes", "."]

FROM scratch
COPY --from=build /iori-notes /iori-notes
USER 65532:65532
ENTRYPOINT ["/iori-notes"]
