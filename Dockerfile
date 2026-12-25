# Stage 1: Build static Go binary
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /chaski-relay ./cmd/chaski-relay

# Stage 2: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /chaski-relay /usr/local/bin/chaski-relay
VOLUME ["/data"]
EXPOSE 8090
ENV CHASKI_RELAY_ADDR=0.0.0.0:8090
ENV CHASKI_RELAY_DATA=/data
ENTRYPOINT ["chaski-relay"]
CMD ["serve"]
