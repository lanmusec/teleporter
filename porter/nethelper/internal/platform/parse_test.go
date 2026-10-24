package platform

import (
	"net/netip"
	"testing"

	"github.com/lanmusec/teleporter/porter/nethelper/internal/routing"
)

func TestParseBSDPrefix(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"10.1.2/24", "10.1.2.0/24", true},
		{"10.1.2.0/24", "10.1.2.0/24", true},
		{"10.113.20/22", "10.113.20.0/22", true},
		{"10.1.2.3", "10.1.2.3/32", true},
		{"10", "10.0.0.0/8", true},
		{"169.254", "169.254.0.0/16", true},
		{"192.168.1", "192.168.1.0/24", true},
		{"default", "", false},
		{"10.1.2.0/33", "", false},
		{"300.1.2.0/24", "", false},
		{"2001:db8::/32", "", false},
	}
	for _, tt := range tests {
		got, ok := parseBSDPrefix(tt.in)
		if ok != tt.ok {
			t.Fatalf("parseBSDPrefix(%q) ok=%v want %v", tt.in, ok, tt.ok)
		}
		if ok && got.String() != tt.want {
			t.Fatalf("parseBSDPrefix(%q) = %s want %s", tt.in, got, tt.want)
		}
	}
}

func TestParseNetstatRoutes(t *testing.T) {
	out := `Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.1.1        UGScg          en0
127                127.0.0.1          UCS            lo0
10.113.20/22       link#11            UCS            en0      !
10.1.2.0/24        link#14            UCSI          utun5
169.254            link#11            UCS            en0      !
224.0.0/4          link#11            UmCS           en0      !
`
	routes := parseNetstatRoutes(out)
	want := []routing.ExistingRoute{
		{Prefix: netip.MustParsePrefix("127.0.0.0/8"), Iface: "lo0"},
		{Prefix: netip.MustParsePrefix("10.113.20.0/22"), Iface: "en0"},
		{Prefix: netip.MustParsePrefix("10.1.2.0/24"), Iface: "utun5"},
		{Prefix: netip.MustParsePrefix("169.254.0.0/16"), Iface: "en0"},
		{Prefix: netip.MustParsePrefix("224.0.0.0/4"), Iface: "en0"},
	}
	if len(routes) != len(want) {
		t.Fatalf("got %d routes %v, want %d", len(routes), routes, len(want))
	}
	for i := range want {
		if routes[i] != want[i] {
			t.Fatalf("route[%d] = %+v want %+v", i, routes[i], want[i])
		}
	}
}

func TestMaskBits(t *testing.T) {
	tests := []struct {
		mask string
		bits int
		ok   bool
	}{
		{"255.255.255.0", 24, true},
		{"255.255.0.0", 16, true},
		{"0.0.0.0", 0, true},
		{"255.0.255.0", 0, false},
		{"2001:db8::", 0, false},
	}
	for _, tt := range tests {
		bits, ok := maskBits(netip.MustParseAddr(tt.mask))
		if ok != tt.ok || (ok && bits != tt.bits) {
			t.Fatalf("maskBits(%s) = %d,%v want %d,%v", tt.mask, bits, ok, tt.bits, tt.ok)
		}
	}
}

func TestParseRoutePrintRoutes(t *testing.T) {
	out := `===========================================================================
Schnittstellenliste
 12...00 ff 12 34 56 78 ......Intel(R) Ethernet
  1...........................Software Loopback Interface 1
===========================================================================

IPv4-Routentabelle
===========================================================================
Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25
       10.10.0.0      255.255.0.0         On-link      198.18.0.1      1
      127.0.0.0        255.0.0.0         On-link       127.0.0.1    331
       10.20.0.0      255.0.255.0         On-link     192.168.1.10    281
===========================================================================
Ständige Routen:
  Keine
`
	routes := parseRoutePrintRoutes(out)
	want := []routing.ExistingRoute{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Iface: "192.168.1.10"},
		{Prefix: netip.MustParsePrefix("10.10.0.0/16"), Iface: "198.18.0.1"},
		{Prefix: netip.MustParsePrefix("127.0.0.0/8"), Iface: "127.0.0.1"},
	}
	if len(routes) != len(want) {
		t.Fatalf("got %d routes %v, want %d", len(routes), routes, len(want))
	}
	for i := range want {
		if routes[i] != want[i] {
			t.Fatalf("route[%d] = %+v want %+v", i, routes[i], want[i])
		}
	}
}

func TestParseIPRouteOutput(t *testing.T) {
	out := `default via 192.168.1.1 dev eno1 proto dhcp src 192.168.1.10 metric 100
10.10.0.0/16 via 192.168.1.1 dev eno1
10.20.0.0/24 dev tporter0 scope link
192.168.1.0/24 dev eno1 proto kernel scope link src 192.168.1.10
unreachable 10.0.0.0/8
2001:db8::/32 dev eth0
`
	routes := parseIPRouteOutput(out)
	want := []routing.ExistingRoute{
		{Prefix: netip.MustParsePrefix("10.10.0.0/16"), Iface: "eno1"},
		{Prefix: netip.MustParsePrefix("10.20.0.0/24"), Iface: "tporter0"},
		{Prefix: netip.MustParsePrefix("192.168.1.0/24"), Iface: "eno1"},
	}
	if len(routes) != len(want) {
		t.Fatalf("got %d routes %v, want %d", len(routes), routes, len(want))
	}
	for i := range want {
		if routes[i] != want[i] {
			t.Fatalf("route[%d] = %+v want %+v", i, routes[i], want[i])
		}
	}
}

func TestParseResolvectlDNS(t *testing.T) {
	out := `Global: 8.8.8.8 1.1.1.1
Link 2 (enp0s3):
   8.8.4.4
   8.8.8.8
Link 3 (wg0): 10.0.0.1
Link 5 (tporter0):
   198.18.0.2
`
	links := parseResolvectlDNS(out)
	if len(links) != 4 {
		t.Fatalf("got %d links: %+v", len(links), links)
	}
	if !links[0].Global || len(links[0].Servers) != 2 {
		t.Fatalf("global link = %+v", links[0])
	}
	if links[1].Name != "enp0s3" || !sameServers(links[1].Servers, []string{"8.8.4.4", "8.8.8.8"}) {
		t.Fatalf("link 2 = %+v", links[1])
	}
	if links[2].Name != "wg0" || !sameServers(links[2].Servers, []string{"10.0.0.1"}) {
		t.Fatalf("link 3 = %+v", links[2])
	}
	if links[3].Name != "tporter0" || !sameServers(links[3].Servers, []string{"198.18.0.2"}) {
		t.Fatalf("link 5 = %+v", links[3])
	}
}

func TestParseResolvConf(t *testing.T) {
	content := `# managed by NetworkManager
search corp.local example.com
nameserver 8.8.8.8
nameserver 2001:4860:4860::8888
nameserver 1.1.1.1 # backup
options edns0
`
	servers := parseResolvConf(content)
	want := []netip.AddrPort{
		netip.MustParseAddrPort("8.8.8.8:53"),
		netip.MustParseAddrPort("1.1.1.1:53"),
	}
	if len(servers) != len(want) {
		t.Fatalf("got %v want %v", servers, want)
	}
	for i := range want {
		if servers[i] != want[i] {
			t.Fatalf("server[%d] = %v want %v", i, servers[i], want[i])
		}
	}
}

func TestParseScutilDNS(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : corp.local
  nameserver[0] : 192.168.1.1
  nameserver[1] : 2001:db8::1
  if_index : 12 (en0)
`
	servers := parseScutilDNS(out)
	if len(servers) != 1 || servers[0] != netip.MustParseAddrPort("192.168.1.1:53") {
		t.Fatalf("servers = %v", servers)
	}
}

func TestParseNetworkServiceList(t *testing.T) {
	out := `An asterisk (*) denotes that a network service is disabled.
Wi-Fi
*Thunderbolt Bridge
USB 10/100/1000 LAN
`
	services := parseNetworkServiceList(out)
	want := []string{"Wi-Fi", "USB 10/100/1000 LAN"}
	if len(services) != len(want) {
		t.Fatalf("got %v want %v", services, want)
	}
	for i := range want {
		if services[i] != want[i] {
			t.Fatalf("service[%d] = %q want %q", i, services[i], want[i])
		}
	}
}

func TestParseNetworkServiceListLocalizedBanner(t *testing.T) {
	out := `Ein Sternchen (*) kennzeichnet einen deaktivierten Netzwerkdienst.
Wi-Fi
`
	services := parseNetworkServiceList(out)
	if len(services) != 1 || services[0] != "Wi-Fi" {
		t.Fatalf("services = %v", services)
	}
}

func TestParseNetworksetupDNS(t *testing.T) {
	if got := parseNetworksetupDNS("There aren't any DNS Servers set on Wi-Fi.\n"); len(got) != 0 {
		t.Fatalf("english empty DNS parsed as %v", got)
	}
	if got := parseNetworksetupDNS("Es sind keine DNS-Server konfiguriert.\n"); len(got) != 0 {
		t.Fatalf("localized empty DNS parsed as %v", got)
	}
	got := parseNetworksetupDNS("8.8.8.8\n1.1.1.1\n2001:db8::1\n")
	if !sameServers(got, []string{"8.8.8.8", "1.1.1.1", "2001:db8::1"}) {
		t.Fatalf("servers = %v", got)
	}
}

func TestParseGetDnsClientCSV(t *testing.T) {
	out := `"InterfaceIndex","InterfaceAlias","AddressFamily","Servers"
"12","Ethernet","2","192.168.1.1"
"12","Ethernet","23",""
"13","Wi-Fi, Corp","2","8.8.8.8;1.1.1.1;8.8.8.8"
"14","WLAN","23","fe80::1%14"
`
	entries, err := parseGetDnsClientCSV(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries: %+v", len(entries), entries)
	}
	if entries[0].Index != 12 || entries[0].Family != 4 || !sameServers(entries[0].Servers, []string{"192.168.1.1"}) {
		t.Fatalf("entry 0 = %+v", entries[0])
	}
	if entries[1].Index != 12 || entries[1].Family != 6 || len(entries[1].Servers) != 0 {
		t.Fatalf("entry 1 = %+v", entries[1])
	}
	if entries[2].Alias != "Wi-Fi, Corp" || !sameServers(entries[2].Servers, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("entry 2 = %+v", entries[2])
	}
	if entries[3].Family != 6 || !sameServers(entries[3].Servers, []string{"fe80::1%14"}) {
		t.Fatalf("entry 3 = %+v", entries[3])
	}
}

func TestParseGetDnsClientCSVRejectsUnknownHeader(t *testing.T) {
	if _, err := parseGetDnsClientCSV("\"Index\",\"Name\"\n\"1\",\"x\"\n"); err == nil {
		t.Fatal("expected an error for an unexpected header")
	}
}

func TestParseWinDNSRecord(t *testing.T) {
	key, expected, ok := parseWinDNSRecord("adapter:12:4=198.18.0.2")
	if !ok || key != (dnsAdapterKey{index: 12, family: 4}) || !sameServers(expected, []string{"198.18.0.2"}) {
		t.Fatalf("got key=%+v expected=%v ok=%v", key, expected, ok)
	}
	key, expected, ok = parseWinDNSRecord("adapter:12:6=-")
	if !ok || key != (dnsAdapterKey{index: 12, family: 6}) || len(expected) != 0 {
		t.Fatalf("cleared record got key=%+v expected=%v ok=%v", key, expected, ok)
	}
	for _, record := range []string{
		"",
		"adapter:0:4=198.18.0.2",
		"adapter:12:5=198.18.0.2",
		"adapter:12:4=",
		"service=198.18.0.2",
	} {
		if _, _, ok := parseWinDNSRecord(record); ok {
			t.Fatalf("parseWinDNSRecord(%q) accepted invalid record", record)
		}
	}
}

func TestClassifyDNSRestore(t *testing.T) {
	tests := []struct {
		name     string
		current  []string
		expected []string
		original []string
		want     dnsRestoreDecision
	}{
		{"our value still applied", []string{"198.18.0.2"}, []string{"198.18.0.2"}, []string{"8.8.8.8"}, dnsRestoreApply},
		{"already restored", []string{"8.8.8.8"}, []string{"198.18.0.2"}, []string{"8.8.8.8"}, dnsRestoreAlreadyDone},
		{"already cleared", nil, []string{"198.18.0.2"}, nil, dnsRestoreAlreadyDone},
		{"restore cleared server list", nil, nil, []string{"8.8.8.8"}, dnsRestoreApply},
		{"external change", []string{"1.1.1.1"}, []string{"198.18.0.2"}, []string{"8.8.8.8"}, dnsRestoreConflict},
		{"server order is not a change", []string{"1.1.1.1", "8.8.8.8"}, []string{"198.18.0.2"}, []string{"8.8.8.8", "1.1.1.1"}, dnsRestoreAlreadyDone},
	}
	for _, tt := range tests {
		if got := classifyDNSRestore(tt.current, tt.expected, tt.original); got != tt.want {
			t.Fatalf("%s: classifyDNSRestore(%v, %v, %v) = %v want %v", tt.name, tt.current, tt.expected, tt.original, got, tt.want)
		}
	}
}

func TestRewriteResolvConf(t *testing.T) {
	content := `# managed
nameserver 8.8.8.8
nameserver 1.1.1.1
search corp.local example.com
options edns0
`
	want := `# managed
nameserver 198.18.0.2
search corp.local example.com
options edns0
`
	if got := rewriteResolvConf(content, "198.18.0.2"); got != want {
		t.Fatalf("rewrite = %q want %q", got, want)
	}
	if got := rewriteResolvConf("search lan\n", "198.18.0.2"); got != "nameserver 198.18.0.2\nsearch lan\n" {
		t.Fatalf("without nameserver = %q", got)
	}
	if got := rewriteResolvConf("", "198.18.0.2"); got != "nameserver 198.18.0.2\n" {
		t.Fatalf("empty = %q", got)
	}
}
