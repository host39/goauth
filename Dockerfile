FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build -ldflags="-s -w" -trimpath -o /out/goauth ./src/cmd/goauth && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -trimpath -o /out/migrate ./src/cmd/migrate && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -trimpath -o /out/createuser ./src/cmd/createuser

FROM alpine:3.20

RUN apk add --no-cache ca-certificates wget

COPY --from=builder /out/goauth /out/migrate /out/createuser /usr/local/bin/
COPY deploy/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 8100

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["goauth"]
