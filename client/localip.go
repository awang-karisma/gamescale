package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	loopbackIPv4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	cgnatPrefix  = netip.MustParsePrefix("100.64.0.0/10")
)

type localIface struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

// DetectLocalIP determines the machine's primary non-loopback IPv4 address.
// It prefers the source address chosen by the OS routing table for outbound
// traffic, falling back to active non-loopback network interfaces when no
// default route is available or when the default route uses a CGNAT/VPN range.
func DetectLocalIP() (netip.Addr, error) {
	return selectLocalIP(dialOutboundIPv4, listNetIfaces)
}

func dialOutboundIPv4() (netip.Addr, error) {
	conn, err := net.Dial("udp4", "1.1.1.1:80")
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("unexpected local addr type %T", conn.LocalAddr())
	}
	addr := ua.AddrPort().Addr().Unmap()
	if !isUsableLocalIPv4(addr) {
		return netip.Addr{}, fmt.Errorf("outbound local address %s is not a usable IPv4 address", addr)
	}
	return addr, nil
}

func listNetIfaces() ([]localIface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]localIface, 0, len(ifaces))
	for _, iface := range ifaces {
		rawAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var addrs []netip.Addr
		for _, a := range rawAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				addrs = append(addrs, addr.Unmap())
			}
		}
		out = append(out, localIface{
			Name:  iface.Name,
			Flags: iface.Flags,
			Addrs: addrs,
		})
	}
	return out, nil
}

func selectLocalIP(dialFn func() (netip.Addr, error), listFn func() ([]localIface, error)) (netip.Addr, error) {
	dialAddr, dialErr := dialFn()
	if dialErr == nil && isUsableLocalIPv4(dialAddr) && !cgnatPrefix.Contains(dialAddr) {
		return dialAddr, nil
	}

	ifaces, listErr := listFn()
	if listErr == nil {
		var bestAddr netip.Addr
		bestScore := -1
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			for _, addr := range iface.Addrs {
				if !isUsableLocalIPv4(addr) {
					continue
				}
				score := scoreLocalIPv4(iface, addr)
				if score > bestScore {
					bestScore = score
					bestAddr = addr
				}
			}
		}
		if bestAddr.IsValid() {
			if dialErr == nil && isUsableLocalIPv4(dialAddr) && cgnatPrefix.Contains(bestAddr) {
				return dialAddr, nil
			}
			return bestAddr, nil
		}
	}

	if dialErr == nil && isUsableLocalIPv4(dialAddr) {
		return dialAddr, nil
	}

	if dialErr != nil && listErr != nil {
		return netip.Addr{}, fmt.Errorf("no non-loopback local IPv4 address found (route=%v, interfaces=%v)", dialErr, listErr)
	}
	if dialErr != nil {
		return netip.Addr{}, fmt.Errorf("no non-loopback local IPv4 address found (route=%v)", dialErr)
	}
	return netip.Addr{}, errors.New("no non-loopback local IPv4 address found")
}

func isUsableLocalIPv4(addr netip.Addr) bool {
	return addr.IsValid() &&
		addr.Is4() &&
		!addr.IsLoopback() &&
		!addr.IsUnspecified() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast() &&
		!addr.IsMulticast()
}

func scoreLocalIPv4(iface localIface, addr netip.Addr) int {
	if cgnatPrefix.Contains(addr) {
		return 0
	}
	score := 1
	if iface.Flags&net.FlagPointToPoint == 0 {
		score += 2
		if !isVirtualIfaceName(iface.Name) {
			score += 2
		}
	}
	if addr.IsPrivate() {
		score += 4
	}
	return score
}

func isVirtualIfaceName(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "tailscale", "tun", "tap", "wg",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}
