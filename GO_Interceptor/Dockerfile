# Build stage
FROM golang:1.27-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o go-interceptor .

# Runtime stage
FROM alpine:3.25

RUN apk add --no-cache ca-certificates libcap-setcap \
    && adduser -D -H -u 10001 app

WORKDIR /app

COPY --from=builder /app/go-interceptor .

# The TLS private key is readable by root only. This single capability lets the
# unprivileged user read it (docker-compose.yml drops all the others).
RUN setcap cap_dac_override=ep ./go-interceptor

USER app

EXPOSE 4443

ENTRYPOINT ["./go-interceptor"]
