FROM golang:1.26 AS builder

WORKDIR /src

COPY go.mod go.sum ./

RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build \
    -o /out/edge-agent \
    ./cmd/edge-agent

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/forwarding-probe ./cmd/forwarding-probe \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/forwarding-echo ./cmd/forwarding-echo

FROM alpine:3.22 AS monitoring
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/forwarding-probe /forwarding-probe
COPY --from=builder /out/forwarding-echo /forwarding-echo
USER 10001:10001
ENTRYPOINT ["/forwarding-probe"]

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata bash iproute2 iptables nftables util-linux \
    && addgroup -S -g 10001 app \
    && adduser -S -D -H -u 10001 -G app app \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/edge-agent/usage /var/lib/content-protection
USER 10001:10001

COPY --from=builder /out/edge-agent /edge-agent
COPY config.yml.example /etc/edge-agent/config.yml

ENTRYPOINT ["/edge-agent", "-config", "/etc/edge-agent/config.yml"]