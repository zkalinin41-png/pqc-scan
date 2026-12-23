# Build from source: docker build -t pqc-scan . && docker run --rm pqc-scan example.com
FROM golang:1.26-alpine AS build
WORKDIR /app
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /pqc-scan .

FROM alpine:3.22
RUN apk add --no-cache git ca-certificates && adduser -D -u 10001 pqcscan
COPY --from=build /pqc-scan /usr/local/bin/pqc-scan
WORKDIR /src
USER pqcscan
ENTRYPOINT ["pqc-scan"]
