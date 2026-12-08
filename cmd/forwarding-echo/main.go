package main

import (
	"flag"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"
)

func main() {
	address := flag.String("listen", "127.0.0.1:19090", "TCP and UDP listen address")
	sources := flag.String("allow", "", "Comma-separated allowed source IPs")
	flag.Parse()
	allowed := make(map[netip.Addr]bool)
	for _, raw := range strings.Split(*sources, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" {
			log.Fatal("explicit valid source IPs are required")
		}
		allowed[ip.Unmap()] = true
	}
	tcp, err := net.Listen("tcp", *address)
	if err != nil {
		log.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", *address)
	if err != nil {
		log.Fatal(err)
	}
	defer udp.Close()
	isAllowed := func(addr net.Addr) bool {
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return false
		}
		ip, err := netip.ParseAddr(host)
		return err == nil && allowed[ip.Unmap()]
	}
	go func() {
		var b [33]byte
		for {
			n, addr, err := udp.ReadFrom(b[:])
			if err != nil {
				log.Fatal(err)
			}
			if n == 32 && isAllowed(addr) {
				_ = udp.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = udp.WriteTo(b[:n], addr)
			}
		}
	}()
	slots := make(chan struct{}, 32)
	for {
		c, err := tcp.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if !isAllowed(c.RemoteAddr()) {
			_ = c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-slots }()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var b [32]byte
				if _, err := io.ReadFull(c, b[:]); err == nil {
					_, _ = c.Write(b[:])
				}
			}(c)
		default:
			_ = c.Close()
		}
	}
}
