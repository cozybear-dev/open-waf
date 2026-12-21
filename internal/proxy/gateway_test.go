package proxy

import "testing"

func TestParseGateway(t *testing.T) {
	routes := "Iface\tDestination\tGateway\tFlags\neth0\t000011AC\t00000000\t0001\neth0\t00000000\t010011AC\t0003\n"
	if got := parseGateway(routes).String(); got != "172.17.0.1" {
		t.Errorf("%s", got)
	}
	if parseGateway("nonsense").IsValid() {
		t.Error("made up a gateway")
	}
}
