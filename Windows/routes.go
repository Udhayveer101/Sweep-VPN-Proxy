package main

import (
	"math"
	"net"
	"strconv"
	"strings"
)

// Reading `route print -4`. Only the numeric columns are used: the headings and
// "On-link" are localized.

// defaultGateway is the physical default gateway with the lowest metric (Ethernet
// and Wi-Fi can both hold one), or "" while there is none.
// The tunnel's two /1 halves do not match: their mask is 128.0.0.0.
func defaultGateway(table string) string {
	best, bestMetric := "", math.MaxInt
	for _, line := range strings.Split(table, "\n") {
		// "0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.20  25"
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && net.ParseIP(f[2]) != nil {
			m := math.MaxInt - 1 // unreadable metric: still usable
			if len(f) >= 5 {
				if n, err := strconv.Atoi(f[4]); err == nil {
					m = n
				}
			}
			if m < bestMetric {
				best, bestMetric = f[2], m
			}
		}
	}
	return best
}

// repairGateway returns the gateway gaming mode's routes must be applied through
// again, or "" when they are intact or there is no network to apply them to.
//
// Windows drops a route when its interface loses the address (sleep, Wi-Fi off
// and on, a new lease, another network). Without the endpoint pins the tunnel's
// own packets route into the tunnel, and wgtun neither exits nor reports it, so
// nothing else ever puts them back (gamemode.sh routes_ok is the Mac's check).
func repairGateway(table string, endpoints []string) string {
	gw := defaultGateway(table)
	if gw == "" {
		return ""
	}
	have := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) >= 3 {
			have[f[0]+" "+f[1]] = true
			have[f[0]+" "+f[1]+" "+f[2]] = true
		}
	}
	if !have["0.0.0.0 128.0.0.0"] || !have["128.0.0.0 128.0.0.0"] {
		return gw
	}
	for _, ep := range endpoints {
		if !have[ep+" 255.255.255.255 "+gw] {
			return gw
		}
	}
	return ""
}
