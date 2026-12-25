package automation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

// CertificateCheckPolicy is editable independently of the deployment object.
type CertificateCheckPolicy struct {
	Enabled      bool     `json:"enabled"`
	Version      int64    `json:"version"`
	Host         string   `json:"host"`
	SNI          string   `json:"sni,omitempty"`
	Port         int      `json:"port"`
	Addresses    []string `json:"addresses,omitempty"`
	Mode         string   `json:"mode"`
	GraceMinutes int      `json:"grace_minutes"`
}

// TLSEndpoint contains public evidence only. Never persist the TLS transcript or raw errors.
type TLSEndpoint struct {
	Address     string     `json:"address"`
	Status      string     `json:"status"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Chain       string     `json:"chain,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
}

// ErrCheckPolicy signals a configuration that cannot safely be probed.
var ErrCheckPolicy = errors.New("核验域名或 SNI 必须属于证书，地址须为公网 IP（最多 16 个），端口 1–65535，宽限 0–1440 分钟，模式 strict 或 cdn")

const maxCheckAddresses = 16

func checkName(input string, domains []string) (string, error) {
	host, err := dns.CanonicalName(input)
	if err != nil || !strings.Contains(host, ".") || net.ParseIP(host) != nil || strings.HasSuffix(host, ".localhost") {
		return "", ErrCheckPolicy
	}
	for _, domain := range domains {
		suffix, e := dns.CanonicalName(strings.TrimPrefix(domain, "*."))
		if e != nil {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			_, rest, _ := strings.Cut(host, ".")
			if rest == suffix {
				return host, nil
			}
		} else if host == suffix {
			return host, nil
		}
	}
	return "", ErrCheckPolicy
}

func (p *CertificateCheckPolicy) normalize(domains []string) error {
	if p.Mode != "strict" && p.Mode != "cdn" || p.Port < 1 || p.Port > 65535 || p.GraceMinutes < 0 || p.GraceMinutes > 1440 || len(p.Addresses) > maxCheckAddresses {
		return ErrCheckPolicy
	}
	var err error
	if p.Host, err = checkName(p.Host, domains); err != nil {
		return err
	}
	if p.SNI == "" {
		p.SNI = p.Host
	}
	if p.SNI, err = checkName(p.SNI, domains); err != nil {
		return err
	}
	seen := map[netip.Addr]bool{}
	for i, raw := range p.Addresses {
		ip, e := netip.ParseAddr(raw)
		ip = ip.Unmap()
		if e != nil || !remoteCheckIP(ip) || seen[ip] {
			return ErrCheckPolicy
		}
		seen[ip] = true
		p.Addresses[i] = ip.String()
	}
	return nil
}

// Exclude shared, reserved, translation and tunnel space as well as the usual
// private, local and multicast ranges. Reject scoped and IPv4-compatible forms.
var deniedCheckNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{168, 63, 129, 16}), 32), // Azure host services
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 88, 99}), 24), // former 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1}), 23), // IETF protocol assignments
	netip.MustParsePrefix("2001:db8::/32"),
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 2}), 16),    // 6to4
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0x3f, 0xff}), 20), // documentation
}

func publicCheckIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && ip.As16()[0]&0xe0 != 0x20) {
		return false
	}
	for _, prefix := range deniedCheckNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func remoteCheckIP(ip netip.Addr) bool {
	if !publicCheckIP(ip) {
		return false
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addresses {
		if network, ok := addr.(*net.IPNet); ok && network.IP.Equal(ip.AsSlice()) {
			return false
		}
	}
	return true
}

type tlsObserver struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  *x509.CertPool
}

func (o tlsObserver) observe(ctx context.Context, p CertificateCheckPolicy, expected string) []TLSEndpoint {
	// Resolve afresh for each observation. Pin each dial to the checked numeric
	// answer, never handing a hostname to a second resolver or to a proxy.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var addresses []netip.Addr
	if len(p.Addresses) == 0 {
		if o.lookup == nil {
			o.lookup = net.DefaultResolver.LookupNetIP
		}
		ips, err := o.lookup(ctx, "ip", p.Host+".")
		if err != nil || len(ips) == 0 {
			return []TLSEndpoint{{Address: p.Host, Status: "dns_error"}}
		}
		addresses = ips
	} else {
		for _, raw := range p.Addresses {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				return []TLSEndpoint{{Address: p.Host, Status: "blocked"}}
			}
			addresses = append(addresses, ip)
		}
	}
	unique := map[netip.Addr]bool{}
	for _, ip := range addresses {
		unique[ip.Unmap()] = true
	}
	if len(unique) > maxCheckAddresses {
		return []TLSEndpoint{{Address: p.Host, Status: "too_many_addresses"}}
	}
	if o.dial == nil {
		o.dial = (&net.Dialer{}).DialContext
	}
	results := make([]TLSEndpoint, len(unique))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	i := 0
	for ip := range unique {
		idx := i
		i++
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[idx] = o.handshake(ctx, ip, p, expected)
		})
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Address < results[j].Address })
	return results
}

func (o tlsObserver) handshake(ctx context.Context, ip netip.Addr, p CertificateCheckPolicy, expected string) TLSEndpoint {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(p.Port))
	result := TLSEndpoint{Address: addr, Status: "blocked"}
	if !remoteCheckIP(ip) {
		result.Address = p.Host
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := o.dial(ctx, "tcp", addr)
	if err != nil {
		result.Status = "unreachable"
		if errors.Is(err, context.DeadlineExceeded) {
			result.Status = "timeout"
		}
		return result
	}
	defer conn.Close()
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || peer.AddrPort().Addr().Unmap() != ip || peer.Port != p.Port || !remoteCheckIP(ip) {
		return result
	}
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		result.Status = "unreachable"
		return result
	}
	result.Status = "handshake_failed"
	// The requested SNI may differ from the hostname under test. Run normal
	// Web PKI verification for the latter inside the handshake, also retaining
	// evidence for untrusted or expired certificates. No application bytes sent.
	client := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: p.SNI, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			leaf := cs.PeerCertificates[0]
			digest := sha256.Sum256(leaf.Raw)
			result.Fingerprint = hex.EncodeToString(digest[:])
			result.NotAfter = &leaf.NotAfter
			chain := sha256.New()
			chain.Write(leaf.Raw)
			pool := x509.NewCertPool()
			for _, cert := range cs.PeerCertificates[1:] {
				pool.AddCert(cert)
				chain.Write(cert.Raw)
			}
			result.Chain = hex.EncodeToString(chain.Sum(nil))
			_, err := leaf.Verify(x509.VerifyOptions{DNSName: p.Host, Roots: o.roots, Intermediates: pool})
			if err != nil {
				var name x509.HostnameError
				var invalid x509.CertificateInvalidError
				switch {
				case errors.As(err, &name):
					result.Status = "wrong_host"
				case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
					result.Status = "invalid_time"
				default:
					result.Status = "untrusted_chain"
				}
			}
			return err
		}})
	if err = client.HandshakeContext(ctx); err != nil {
		var network net.Error
		if ctx.Err() != nil || errors.As(err, &network) && network.Timeout() {
			result.Status = "timeout"
		}
		return result
	}
	result.Status = "passed"
	if p.Mode != "cdn" && result.Fingerprint != expected {
		result.Status = "mismatch"
	}
	return result
}
