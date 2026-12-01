// Package scripts embeds the host egress helper used by the edge agent.
package scripts

import _ "embed"

//go:embed full-route-egress.sh
var FullRouteEgress string
