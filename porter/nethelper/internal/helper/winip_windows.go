//go:build windows

package helper

import (
	"errors"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipPrefixOriginManual = 1
	ipSuffixOriginManual = 1
	ipDadStatePreferred  = 4
	infiniteLifetime     = 0xffffffff
)

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

	procSetIpInterfaceEntry             = modIphlpapi.NewProc("SetIpInterfaceEntry")
	procInitializeUnicastIpAddressEntry = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIpAddressEntry     = modIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitializeIpForwardEntry        = modIphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = modIphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = modIphlpapi.NewProc("DeleteIpForwardEntry2")
)

type interfaceInfo struct {
	LUID  uint64
	Index uint32
	Alias string
	MTU   uint32
}

type ipAddressEntry struct {
	Addr netip.Addr
	LUID uint64
}

type ipRouteEntry struct {
	Prefix netip.Prefix
	LUID   uint64
}

// interfaceByAlias resolves a network adapter's friendly name to its LUID and
// IP interface properties.
func interfaceByAlias(alias string) (interfaceInfo, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	const family = 0 // AF_UNSPEC: also see adapters without an IPv4 address yet
	var size uint32
	err := windows.GetAdaptersAddresses(family, flags, 0, nil, &size)
	if err != nil && !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return interfaceInfo{}, windows.ERROR_FILE_NOT_FOUND
		}
		return interfaceInfo{}, err
	}
	if size == 0 {
		return interfaceInfo{}, windows.ERROR_FILE_NOT_FOUND
	}
	buf := make([]byte, size)
	first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err := windows.GetAdaptersAddresses(family, flags, 0, first, &size); err != nil {
		return interfaceInfo{}, err
	}
	for adapter := first; adapter != nil; adapter = adapter.Next {
		name := windows.UTF16PtrToString(adapter.FriendlyName)
		if !strings.EqualFold(name, alias) {
			continue
		}
		return interfaceInfo{LUID: adapter.Luid, Index: adapter.IfIndex, Alias: name, MTU: adapter.Mtu}, nil
	}
	return interfaceInfo{}, windows.ERROR_FILE_NOT_FOUND
}

func interfaceByLUID(luid uint64) (interfaceInfo, error) {
	row := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: luid}
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return interfaceInfo{}, err
	}
	return interfaceInfo{LUID: luid, Index: row.InterfaceIndex, MTU: row.NlMtu}, nil
}

func setInterfaceMTU(luid uint64, mtu int) error {
	row := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceLuid: luid}
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return err
	}
	row.NlMtu = uint32(mtu)
	if row.SitePrefixLength > 32 {
		row.SitePrefixLength = 0
	}
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = 0
	row.OtherStatefulConfigurationSupported = 0
	return callIPHelper(procSetIpInterfaceEntry, uintptr(unsafe.Pointer(&row)))
}

func addUnicastAddress(luid uint64, addr netip.Addr) error {
	var row windows.MibUnicastIpAddressRow
	procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	setRawSockaddrInet6(&row.Address, addr)
	row.OnLinkPrefixLength = 32
	row.PrefixOrigin = ipPrefixOriginManual
	row.SuffixOrigin = ipSuffixOriginManual
	row.ValidLifetime = infiniteLifetime
	row.PreferredLifetime = infiniteLifetime
	row.DadState = ipDadStatePreferred
	return callIPHelper(procCreateUnicastIpAddressEntry, uintptr(unsafe.Pointer(&row)))
}

func deleteUnicastAddress(luid uint64, addr netip.Addr) error {
	var row windows.MibUnicastIpAddressRow
	row.InterfaceLuid = luid
	setRawSockaddrInet6(&row.Address, addr)
	row.OnLinkPrefixLength = 32
	return callIPHelper(procDeleteUnicastIpAddressEntry, uintptr(unsafe.Pointer(&row)))
}

func addForwardRoute(luid uint64, index uint32, prefix netip.Prefix, metric uint32) error {
	var row windows.MibIpForwardRow2
	procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.InterfaceIndex = index
	setRawSockaddrInet(&row.DestinationPrefix.Prefix, prefix.Addr())
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	setRawSockaddrInet(&row.NextHop, netip.IPv4Unspecified())
	row.Metric = metric
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	row.ValidLifetime = infiniteLifetime
	row.PreferredLifetime = infiniteLifetime
	row.Immortal = 1
	return callIPHelper(procCreateIpForwardEntry2, uintptr(unsafe.Pointer(&row)))
}

func deleteForwardRoute(luid uint64, prefix netip.Prefix) error {
	var row windows.MibIpForwardRow2
	row.InterfaceLuid = luid
	setRawSockaddrInet(&row.DestinationPrefix.Prefix, prefix.Addr())
	row.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
	setRawSockaddrInet(&row.NextHop, netip.IPv4Unspecified())
	return callIPHelper(procDeleteIpForwardEntry2, uintptr(unsafe.Pointer(&row)))
}

func unicastAddresses() ([]ipAddressEntry, error) {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_INET, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	out := make([]ipAddressEntry, 0, len(rows))
	for i := range rows {
		addr, ok := rawSockaddrInet6Addr(&rows[i].Address)
		if !ok {
			continue
		}
		out = append(out, ipAddressEntry{Addr: addr, LUID: rows[i].InterfaceLuid})
	}
	return out, nil
}

func ipRoutes() ([]ipRouteEntry, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table.NumEntries == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	out := make([]ipRouteEntry, 0, len(rows))
	for i := range rows {
		prefix, ok := rawSockaddrInetPrefix(&rows[i].DestinationPrefix.Prefix, rows[i].DestinationPrefix.PrefixLength)
		if !ok {
			continue
		}
		out = append(out, ipRouteEntry{Prefix: prefix, LUID: rows[i].InterfaceLuid})
	}
	return out, nil
}

func callIPHelper(proc *windows.LazyProc, args ...uintptr) error {
	r0, _, _ := proc.Call(args...)
	if r0 != 0 {
		return syscall.Errno(r0)
	}
	return nil
}

func isNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_FOUND)
}

func setRawSockaddrInet6(raw *windows.RawSockaddrInet6, addr netip.Addr) {
	*raw = windows.RawSockaddrInet6{}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
	sa.Family = windows.AF_INET
	sa.Addr = addr.As4()
}

func setRawSockaddrInet(raw *windows.RawSockaddrInet, addr netip.Addr) {
	*raw = windows.RawSockaddrInet{}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
	sa.Family = windows.AF_INET
	sa.Addr = addr.As4()
}

func rawSockaddrInet6Addr(raw *windows.RawSockaddrInet6) (netip.Addr, bool) {
	if raw.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
	return netip.AddrFrom4(sa.Addr), true
}

func rawSockaddrInetAddr(raw *windows.RawSockaddrInet) (netip.Addr, bool) {
	if raw.Family != windows.AF_INET {
		return netip.Addr{}, false
	}
	sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
	return netip.AddrFrom4(sa.Addr), true
}

func rawSockaddrInetPrefix(raw *windows.RawSockaddrInet, bits uint8) (netip.Prefix, bool) {
	addr, ok := rawSockaddrInetAddr(raw)
	if !ok || int(bits) > 32 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, int(bits)), true
}
