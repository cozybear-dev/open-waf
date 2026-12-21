package proxy

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
)

// containerGateway returns the address of the container's default gateway, or
// nothing outside a container. Docker hides visitors behind it in some setups,
// and then they all look like one.
func containerGateway() netip.Addr {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		return netip.Addr{}
	}
	b, _ := os.ReadFile("/proc/net/route")
	return parseGateway(string(b))
}

func parseGateway(routes string) netip.Addr {
	for line := range strings.Lines(routes) {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var a [4]byte
		binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(b))
		return netip.AddrFrom4(a)
	}
	return netip.Addr{}
}
