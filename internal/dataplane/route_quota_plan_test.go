package dataplane

import (
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
)

func TestRouteQuotaPlanSharesBothDirectionsAndProtocols(t *testing.T) {
	id := uuid.New()
	table := &nftables.Table{}
	chain := &nftables.Chain{}
	gate := []expr.Any{&expr.Lookup{SetName: "expiry"}}
	matches := [][]expr.Any{{&expr.Cmp{}}, {&expr.Cmp{}}, {&expr.Cmp{}}, {&expr.Cmp{}}}
	for _, unlimited := range []bool{false, true} {
		rules, err := routeQuotaRules(table, chain, id, matches, []bool{false, true, false, true}, gate, unlimited)
		if err != nil || len(rules) != 8 {
			t.Fatalf("invalid plan: %v", err)
		}
		for i := range matches {
			permit := rules[2*i].Exprs
			if permit[1] != gate[0] {
				t.Fatal("expiry gate must precede quota and accounting")
			}
			if !unlimited {
				quota, ok := permit[2].(*expr.Objref)
				if !ok || quota.Type != int(nftables.ObjTypeQuota) || quota.Name != routeQuotaName(id) {
					t.Fatal("directions and protocols must use one quota")
				}
			}
			counter, ok := permit[len(permit)-2].(*expr.Objref)
			if !ok || counter.Type != int(nftables.ObjTypeCounter) || counter.Name != routeQuotaCounterName(id, i%2 == 1) {
				t.Fatal("incorrect directional counter")
			}
			drop := rules[2*i+1].Exprs
			if drop[len(drop)-1].(*expr.Verdict).Kind != expr.VerdictDrop {
				t.Fatal("failed quota match must drop")
			}
		}
	}
}
