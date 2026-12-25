package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

const checkFixtureHost = "www.example.test"

type checkPKI struct {
	pool                         *x509.CertPool
	current, old, expired, other tls.Certificate
	fingerprint                  string
}

func checkCertificateFixture(t *testing.T) checkPKI {
	t.Helper()
	now := time.Now()
	issue := func(n int64, host string, isCA bool, until time.Time, parent *x509.Certificate, signer ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: fmt.Sprint("fixture-", n)}, NotBefore: now.Add(-24 * time.Hour), NotAfter: until, IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
		if isCA {
			cert.KeyUsage |= x509.KeyUsageCertSign
		} else {
			cert.DNSNames = []string{host}
		}
		if parent == nil {
			parent, signer = cert, key
		}
		raw, err := x509.CreateCertificate(rand.Reader, cert, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, key
	}
	valid := now.Add(24 * time.Hour)
	root, rk := issue(1, "", true, valid, nil, nil)
	issuer, ik := issue(2, "", true, valid, root, rk)
	leaf := func(n int64, name string, until time.Time) tls.Certificate {
		c, key := issue(n, name, false, until, issuer, ik)
		return tls.Certificate{Certificate: [][]byte{c.Raw, issuer.Raw}, PrivateKey: key, Leaf: c}
	}
	f := checkPKI{pool: x509.NewCertPool(), current: leaf(3, checkFixtureHost, valid), old: leaf(4, checkFixtureHost, valid), expired: leaf(5, checkFixtureHost, now.Add(-time.Hour)), other: leaf(6, "other.example.test", valid)}
	f.pool.AddCert(root)
	fp := sha256.Sum256(f.current.Leaf.Raw)
	f.fingerprint = hex.EncodeToString(fp[:])
	return f
}

type fixtureTLSConn struct {
	net.Conn
	peer *net.TCPAddr
}

func (c fixtureTLSConn) RemoteAddr() net.Addr { return c.peer }
func checkFixtureIP(n byte) netip.Addr        { return netip.AddrFrom4([4]byte{11, 22, 33, n}) }

// No network traffic: the mock dialer presents the selected address on a pipe.
func (f checkPKI) observer(t *testing.T, certificates ...tls.Certificate) tlsObserver {
	t.Helper()
	var ips []netip.Addr
	for i := range certificates {
		ips = append(ips, checkFixtureIP(byte(i+1)))
	}
	return tlsObserver{roots: f.pool, lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != checkFixtureHost+"." {
			t.Errorf("lookup %s %s", network, host)
		}
		return ips, nil
	}, dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || network != "tcp" || ap.Port() != 443 {
			return nil, fmt.Errorf("unexpected connection: %s", addr)
		}
		index := int(ap.Addr().As4()[3]) - 1
		if index < 0 || index >= len(certificates) {
			return nil, fmt.Errorf("fixture endpoint mismatch")
		}
		client, server := net.Pipe()
		server.SetDeadline(time.Now().Add(time.Second))
		go func() {
			defer server.Close()
			tc := tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if h.ServerName != checkFixtureHost {
					return &f.other, nil
				}
				return &certificates[index], nil
			}})
			if tc.Handshake() == nil {
				io.Copy(io.Discard, tc)
			}
		}()
		return fixtureTLSConn{client, net.TCPAddrFromAddrPort(ap)}, nil
	}}
}

func checkFixturePolicy() CertificateCheckPolicy {
	return CertificateCheckPolicy{Enabled: true, Host: checkFixtureHost, SNI: checkFixtureHost, Port: 443, Mode: "strict", GraceMinutes: 15}
}

func TestCertificateCheckTLSMixedHostsCDNAndChain(t *testing.T) {
	f := checkCertificateFixture(t)
	incomplete := f.current
	incomplete.Certificate = incomplete.Certificate[:1]
	p := checkFixturePolicy()
	o := f.observer(t, f.current, f.current, f.old, incomplete, f.expired, f.other)
	for _, mode := range []string{"strict", "cdn"} {
		p.Mode = mode
		got := o.observe(t.Context(), p, f.fingerprint)
		want := []string{"passed", "passed", "mismatch", "untrusted_chain", "invalid_time", "wrong_host"}
		if mode == "cdn" {
			want[2] = "passed"
		}
		if len(got) != len(want) {
			t.Fatal(got)
		}
		for i, ep := range got {
			if ep.Status != want[i] || ep.Chain == "" || ep.NotAfter == nil || ep.Address != checkFixtureIP(byte(i+1)).String()+":443" {
				t.Errorf("%s endpoint %d = %+v, want %s", mode, i, ep, want[i])
			}
		}
		if got[2].Fingerprint == f.fingerprint || got[0].Fingerprint != f.fingerprint {
			t.Fatal("CDN must report the real leaf")
		}
	}
	p.SNI = "other.example.test"
	if got := f.observer(t, f.current).observe(t.Context(), p, f.fingerprint); got[0].Status != "wrong_host" {
		t.Fatal(got)
	}
}

func TestCertificateCheckTLSAddressGuardTimeoutAndRebinding(t *testing.T) {
	p := checkFixturePolicy()
	for _, addr := range []string{"localhost", "127.0.0.1", "::1", "169.254.169.254", "10.0.0.3", "100.90.0.1", "fd00::2", "::ffff:192.168.0.1", "fe80::1%lo", "2001:db8::1"} {
		q := p
		q.Addresses = []string{addr}
		if q.normalize([]string{"*.example.test"}) == nil {
			t.Fatal("accepted", addr)
		}
	}
	if p.normalize([]string{"*.test"}) == nil {
		t.Fatal("wildcard covered two levels")
	}
	var dials, lookups atomic.Int32
	closed := make(chan struct{})
	o := tlsObserver{lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{checkFixtureIP(1)}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}, dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		go func() {
			defer close(closed)
			defer b.Close()
			b.SetDeadline(time.Now().Add(time.Second))
			io.Copy(io.Discard, b)
		}()
		return fixtureTLSConn{a, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}, nil
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if got := o.observe(ctx, p, "unused")[0].Status; got != "timeout" && got != "handshake_failed" {
		t.Fatal(got)
	}
	select {
	case <-closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timeout leaked connection")
	}
	if got := o.observe(t.Context(), p, "unused")[0].Status; got != "blocked" || dials.Load() != 1 {
		t.Fatal("DNS change was not rechecked", got, dials.Load())
	}
	// Even a dialer returning a different peer cannot cause a handshake.
	p.Addresses = []string{checkFixtureIP(1).String()}
	o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return fixtureTLSConn{a, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}, nil
	}
	if got := o.observe(t.Context(), p, "unused")[0].Status; got != "blocked" {
		t.Fatal(got)
	}
}
