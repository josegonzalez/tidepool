package hosts

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// ErrAddressRefused means a host's address leads only to addresses
// Tidepool never connects to.
var ErrAddressRefused = errors.New("hosts: the host's address leads to an address Tidepool doesn't connect to")

// refusedNets are the networks and addresses a host can't be reached at
// besides the unspecified, loopback, link-local and multicast ones: "this
// network", which some systems take for the machine itself, the
// broadcast address and the metadata services of clouds that aren't
// link-local, which hand out a machine's credentials.
var refusedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure
	netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud
	netip.MustParsePrefix("fd00:ec2::/32"),      // AWS
	netip.MustParsePrefix("fd20:ce::254/128"),   // Google Cloud
}

// The IPv6 networks whose addresses hold an IPv4 one that the packets may
// go to instead: in their last 4 bytes, or for 6to4 in bytes 2 to 5.
var (
	embedded4 = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::ffff:0:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// RefusedAddr reports whether a host can't be reached at ip: an address
// of the control server itself, of its link or of a cloud's metadata
// service (§7.35.1), also when it is an IPv4 one within an IPv6 address.
func RefusedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return true
	}
	for _, n := range refusedNets {
		if n.Contains(ip) {
			return true
		}
	}
	if ip.Is4() {
		return false
	}
	b := ip.As16()
	if sixToFour.Contains(ip) {
		return RefusedAddr(netip.AddrFrom4([4]byte(b[2:6])))
	}
	for _, n := range embedded4 {
		if n.Contains(ip) {
			return RefusedAddr(netip.AddrFrom4([4]byte(b[12:16])))
		}
	}
	return false
}

// dialTimeout bounds connecting to one of a host's addresses, so one that
// doesn't answer leaves time for the next.
const dialTimeout = 10 * time.Second

// CheckDialTimeout is Dialer.Timeout for the health checks, which have
// checkTimeout for all of a host's addresses.
const CheckDialTimeout = 4 * time.Second

// Dialer connects to agentless hosts. Its zero value uses the system's
// resolver and network.
type Dialer struct {
	// Lookup resolves a host name.
	Lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// Dial connects to an IP address and port.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds connecting to one address; dialTimeout when 0.
	Timeout time.Duration
}

// DialHost connects to the agentless host's sshd. It resolves the host's
// address itself, checks each address it finds (RefusedAddr) and
// connects to those that pass, so a name can't lead elsewhere between the
// check and the connection.
func (d Dialer) DialHost(ctx context.Context, h Host) (net.Conn, error) {
	if h.Mode != ModeAgentless || h.Address == "" {
		return nil, fmt.Errorf("hosts: host %s has no address", h.ID)
	}
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(h.Address); err == nil {
		ips = append(ips, ip)
	} else {
		lookup := d.Lookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		if ips, err = lookup(ctx, "ip", h.Address); err != nil {
			return nil, fmt.Errorf("hosts: looking up %s: %w", h.Address, err)
		}
	}
	dial := d.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var errs []error
	refused := 0
	for _, ip := range ips {
		if RefusedAddr(ip) {
			refused++
			errs = append(errs, fmt.Errorf("hosts: %s is an address Tidepool doesn't connect to", ip))
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, cmp.Or(d.Timeout, dialTimeout))
		c, err := dial(dctx, "tcp", net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(h.Port)))
		cancel()
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("hosts: %s has no addresses", h.Address)
	}
	if refused == len(errs) {
		errs = append([]error{ErrAddressRefused}, errs...)
	}
	return nil, errors.Join(errs...)
}
