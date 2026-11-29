package main

import (
	"strings"
	"testing"
)

func TestRepairGateway(t *testing.T) {
	const (
		def   = "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25\n"
		halfA = "          0.0.0.0        128.0.0.0         On-link        172.16.0.2      5\n"
		halfB = "        128.0.0.0        128.0.0.0    Auf Verbindung      172.16.0.2      5\n"
		pin   = "    162.159.192.3  255.255.255.255      192.168.1.1     192.168.1.20     26\n"
	)
	moved := strings.ReplaceAll(def, "192.168.1.1 ", "10.0.0.1 ")
	// The whole of `route print -4`, with On-link rows around the ones we read.
	full := func(rows string) string {
		return `===========================================================================
Interface List
 12...aa bb cc dd ee ff ......Intel(R) Wi-Fi 6 AX201 160MHz
 31...........................WireSock / Wintun Userspace Tunnel
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
` + rows + `        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
       172.16.0.2  255.255.255.255         On-link        172.16.0.2    261
     192.168.1.20  255.255.255.255         On-link      192.168.1.20    281
        224.0.0.0        240.0.0.0         On-link        172.16.0.2    261
===========================================================================
Persistent Routes:
  None
`
	}
	eps := []string{"162.159.192.3"}
	for name, c := range map[string]struct{ table, want string }{
		"intact":                                    {def + halfA + halfB + pin, ""},
		"intact, real layout":                       {strings.ReplaceAll(full(def+halfA+halfB+pin), "\n", "\r\n"), ""},
		"pin dropped, real layout":                  {full(def + halfA + halfB), "192.168.1.1"},
		"pin dropped with the address":              {def + halfA + halfB, "192.168.1.1"},
		"another network's gateway":                 {moved + halfA + halfB + pin, "10.0.0.1"},
		"split default gone":                        {def + pin, "192.168.1.1"},
		"two defaults, lowest metric listed second": {"  0.0.0.0          0.0.0.0      172.16.5.1     172.16.5.9     50\n" + def + halfA + halfB + pin, ""},
		"no network yet":                            {halfA + halfB, ""},
	} {
		if got := repairGateway(c.table, eps); got != c.want {
			t.Errorf("%s: repairGateway = %q, want %q", name, got, c.want)
		}
	}
}
