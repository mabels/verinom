FROM golang:1.25 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/verinom ./cmd/verinom

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/verinom /usr/local/bin/verinom
ENTRYPOINT ["/usr/local/bin/verinom"]
CMD ["-config", "/etc/verinom/verinom.yaml"]
