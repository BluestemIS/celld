FROM docker.io/library/golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/rhizod ./cmd/rhizod

FROM docker.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates && \
    addgroup -g 10001 -S rhizodash && \
    adduser -u 10001 -S -G rhizodash -h /app rhizodash
COPY --from=builder /out/rhizod /usr/local/bin/rhizod
USER 10001:10001
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/rhizod", "dashboard"]
