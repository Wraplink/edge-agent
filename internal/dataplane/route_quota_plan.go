package dataplane

import (
	"fmt"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/google/uuid"
)

// routeQuotaName is stable across both directions and all protocols.
// Never reuse the name for a new reservation.
func routeQuotaName(id uuid.UUID) string {
	return "wlquota_" + id.String()
}

// routeQuotaRules builds rules for a dedicated strict enforcement chain.
// The caller must install the named quota object, expiry gate and fallback
// drop atomically. These rules alone do not enable strict forwarding.
func routeQuotaRules(table *nftables.Table, chain *nftables.Chain, id uuid.UUID, matches [][]expr.Any) ([]*nftables.Rule, error) {
	if table == nil || chain == nil || id == uuid.Nil || len(matches) == 0 {
		return nil, fmt.Errorf("invalid route quota plan")
	}
	name := routeQuotaName(id)
	rules := make([]*nftables.Rule, 0, len(matches))
	for _, match := range matches {
		if len(match) == 0 {
			return nil, fmt.Errorf("empty route quota match")
		}
		expressions := append([]expr.Any(nil), match...)
		expressions = append(expressions,
			&expr.Objref{Type: int(nftables.ObjTypeQuota), Name: name},
			&expr.Verdict{Kind: expr.VerdictReturn},
		)
		rules = append(rules, &nftables.Rule{Table: table, Chain: chain, Exprs: expressions, UserData: []byte(name)})
	}
	return rules, nil
}
