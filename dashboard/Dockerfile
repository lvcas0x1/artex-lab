# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/waf-dashboard .

FROM alpine:3.25
RUN apk add --no-cache ca-certificates tzdata \
 && mkdir -p /data
COPY --from=build /out/waf-dashboard /usr/local/bin/waf-dashboard
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/waf-dashboard"]
