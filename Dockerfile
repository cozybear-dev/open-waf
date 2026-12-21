FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
# no_fs_access: the rules are built in, so nothing needs a writable disk.
RUN CGO_ENABLED=0 go build -tags no_fs_access -trimpath -ldflags="-s -w" -o /out/openwaf ./cmd/openwaf \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/openwaf /usr/local/bin/openwaf
COPY --from=build --chown=nonroot:nonroot --chmod=0700 /out/data /var/lib/openwaf
VOLUME /var/lib/openwaf
WORKDIR /etc/openwaf
EXPOSE 8080
ENTRYPOINT ["openwaf"]
CMD ["proxy"]
