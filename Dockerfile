FROM docker.io/library/golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/celld ./cmd/celld

FROM docker.io/library/alpine:3.21
RUN apk add --no-cache ca-certificates && \
    addgroup -g 10001 -S celldash && \
    adduser -u 10001 -S -G celldash -h /app celldash
COPY --from=builder /out/celld /usr/local/bin/celld
USER 10001:10001
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/celld", "dashboard"]
