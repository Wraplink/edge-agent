//go:build linux

package dataplane

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

func TestKernelRouteQuotaStopsAt100Bytes(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires isolated Linux nftables with CAP_NET_ADMIN")
	}
	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "wraplink_quota_test"})
	chain := conn.AddChain(&nftables.Chain{Table: table, Name: "output", Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		conn.DelTable(table)
		if err := conn.Flush(); err != nil {
			t.Error(err)
		}
	}()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	target := socket.LocalAddr().(*net.UDPAddr)
	match := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(target.Port))},
	}
	id := uuid.New()
	if err = installRouteQuota(table, chain, id, 100, time.Now().Add(20*time.Second), [][]expr.Any{match}, []bool{false}, false); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		// 22 payload bytes plus the IPv4 and UDP headers is 50 L3 bytes.
		// A local netfilter drop can surface as EPERM on the sending socket.
		_, err = socket.WriteToUDP(make([]byte, 22), target)
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatal(err)
		}
	}
	if err = socket.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var delivered int
	for {
		n, _, err := socket.ReadFromUDP(make([]byte, 64))
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				break
			}
			t.Fatal(err)
		}
		delivered += n + 28
	}
	if delivered != 100 {
		t.Fatalf("delivered %d L3 bytes; want exactly 100", delivered)
	}
	up, down, err := stopRouteQuota(table, id, 100, false)
	if err != nil || up != 100 || down != 0 {
		t.Fatalf("incorrect admitted counters: %d/%d %v", up, down, err)
	}
}

func TestKernelRouteQuotaStopsEstablishedTCP(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires isolated Linux nftables with CAP_NET_ADMIN")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "wraplink_quota_tcp_test"})
	chain := conn.AddChain(&nftables.Chain{Table: table, Name: "output", Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		conn.DelTable(table)
		if err := conn.Flush(); err != nil {
			t.Error(err)
		}
	}()
	match := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(listener.Addr().(*net.TCPAddr).Port))},
	}
	id := uuid.New()
	if err = installRouteQuota(table, chain, id, 256, time.Now().Add(20*time.Second), [][]expr.Any{match}, []bool{false}, false); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write([]byte("within quota")); err != nil {
		t.Fatal(err)
	}
	if err = peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(peer, make([]byte, len("within quota"))); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(make([]byte, 1024)); err != nil && !errors.Is(err, unix.EPERM) {
		t.Fatal(err)
	}
	if err = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 1024)); n != 0 || err == nil {
		t.Fatalf("oversized TCP segment delivered %d bytes: %v", n, err)
	}
	up, down, err := stopRouteQuota(table, id, 256, false)
	if err != nil || up == 0 || up > 256 || down != 0 {
		t.Fatalf("incorrect admitted counters: %d/%d %v", up, down, err)
	}
}

// Exercise the same inventory, expiry, directional counters and cleanup used
// in refresh. No packet is sent to these fixture addresses.
func TestKernelQuotaInventoryScale(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires isolated network namespace")
	}
	n, err := NewNFT()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		n.conn.DelTable(n.table)
		if err := n.conn.Flush(); err != nil {
			t.Error(err)
		}
	}()
	if err := n.enableRouteQuota([]string{"198.18.0.1"}); err != nil {
		t.Fatal(err)
	}
	baseline, err := n.quotaInventory()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]uuid.UUID, 1000)
	start := time.Now()
	for i := range ids {
		ids[i] = uuid.New()
		var matches [][]expr.Any
		var replies []bool
		for _, proto := range []string{"tcp", "udp"} {
			for _, reply := range []bool{false, true} {
				matches = append(matches, n.routeUsageMatch(liveQuotaLease(), net.IPv4(198, 18, byte(8+i/256), byte(i)).String(), proto, reply))
				replies = append(replies, reply)
			}
		}
		if err := installIndexedQuota(n.table, n.quotaChain, ids[i], 4096, time.Now().Add(45*time.Second), matches, replies, false, baseline); err != nil {
			t.Fatal(i, err)
		}
	}
	installed := time.Now()
	idx, err := n.quotaInventory()
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.closeGates(ids); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		if len(idx.rules[routeQuotaName(id)]) != 8 {
			t.Fatal("missing quota rules", i)
		}
		if _, _, err := stopRouteQuota(n.table, id, 4096, false); err != nil {
			t.Fatal(i, err)
		}
	}
	for i := 0; i < len(ids); i += 8 {
		if err := n.deleteQuotaObjects(idx, ids[i:min(i+8, len(ids))]...); err != nil {
			t.Fatal(i, err)
		}
	}
	end, err := n.quotaInventory()
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.rules) != len(end.rules) || len(baseline.objects) != len(end.objects) || len(baseline.sets) != len(end.sets) {
		t.Fatal("residual rules, objects or expiry sets")
	}
	t.Logf("1000 allowances, 8000 rules: install %v, stop and clean %v", installed.Sub(start), time.Since(installed))
}
