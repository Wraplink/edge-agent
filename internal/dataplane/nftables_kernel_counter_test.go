//go:build linux

package dataplane

import (
	"net"
	"os"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func TestKernelRouteCounterSurvivesRuleRemoval(t *testing.T) {
	if os.Getenv("WRAPLINK_KERNEL_TEST") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires CAP_NET_ADMIN")
	}

	conn := &nftables.Conn{}
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "wraplink_counter_test"})
	defer func() {
		conn.DelTable(table)
		if err := conn.Flush(); err != nil {
			t.Errorf("remove test table: %v", err)
		}
	}()
	// A loopback OUTPUT rule isolates counter lifetime from route topology.
	chain := conn.AddChain(&nftables.Chain{
		Table: table, Name: "probe", Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter,
	})
	counter := &nftables.CounterObj{Table: table, Name: "route_probe"}
	conn.AddObject(counter)
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Objref{Type: int(nftables.ObjTypeCounter), Name: counter.Name},
	}})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	send := func() {
		t.Helper()
		if _, err := socket.WriteToUDP([]byte("count me"), socket.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	read := func() *nftables.CounterObj {
		t.Helper()
		object, err := conn.GetObject(counter)
		if err != nil {
			t.Fatal(err)
		}
		value, ok := object.(*nftables.CounterObj)
		if !ok {
			t.Fatalf("unexpected counter type %T", object)
		}
		return value
	}

	send()
	before := read()
	if before.Packets != 1 || before.Bytes == 0 {
		t.Fatalf("unexpected initial counter value: %+v", before)
	}
	conn.FlushChain(chain)
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	send()
	after := read()
	if after.Packets != before.Packets || after.Bytes != before.Bytes {
		t.Fatalf("counter changed after detaching its rule: before=%+v after=%+v", before, after)
	}
	conn.DeleteObject(counter)
	if err := conn.Flush(); err != nil {
		t.Fatalf("delete sampled counter: %v", err)
	}
}
