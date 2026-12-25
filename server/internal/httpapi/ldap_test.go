package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
	"github.com/dns-manager/dnsmgr/server/internal/store"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
)

// A loopback-only TLS directory implementing bind and exact uid search. This
// exercises the real LDAP client, including TLS trust and BER framing.
type fixtureDirectory struct {
	mode                                      atomic.Value
	endpoint, ca, secret, credential, subject string
}

const testDirectoryBase = "ou=people,dc=example,dc=test"
const testDirectoryReader = "cn=reader,dc=example,dc=test"
const testDirectoryGroup = "cn=operators,dc=example,dc=test"

func newFixtureDirectory(t *testing.T) *fixtureDirectory {
	t.Helper()
	certServer := httptest.NewTLSServer(nil)
	certServer.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certServer.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	d := &fixtureDirectory{endpoint: "ldaps://" + listener.Addr().String(), ca: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certServer.Certificate().Raw})), subject: uuid.NewString()}
	d.secret, _ = cryptobox.RandomHex(24)
	d.credential, _ = cryptobox.RandomHex(16)
	d.mode.Store("active")
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			d.respond(conn)
		}
	}()
	t.Cleanup(func() { listener.Close(); <-stopped })
	return d
}

func (d *fixtureDirectory) respond(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	mode := d.mode.Load().(string)
	text := func(value string) *ber.Packet {
		return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
	}
	searchCount := 0
	service := false
	dn := "uid=alice," + testDirectoryBase
	for {
		request, err := ber.ReadPacket(conn)
		if err != nil || len(request.Children) < 2 {
			return
		}
		op := request.Children[1]
		send := func(tag ber.Tag, fields ...*ber.Packet) {
			result := ber.NewSequence("")
			result.AppendChild(request.Children[0])
			msg := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			for _, field := range fields {
				msg.AppendChild(field)
			}
			result.AppendChild(msg)
			_, _ = conn.Write(result.Bytes())
		}
		status := func(tag ber.Tag, code int) {
			send(tag, ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""), text(""), text(""))
		}
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			if mode == "stall" {
				_, _ = conn.Read(make([]byte, 1))
				return
			}
			if len(op.Children) != 3 {
				return
			}
			name := op.Children[1].Data.String()
			credential := op.Children[2].Data.String()
			service = name == testDirectoryReader && credential == d.secret
			if service || name == dn && credential == d.credential {
				status(ldap.ApplicationBindResponse, 0)
			} else {
				status(ldap.ApplicationBindResponse, 49)
			}
		case ldap.ApplicationSearchRequest:
			if !service || len(op.Children) < 8 || op.Children[0].Data.String() != testDirectoryBase || op.Children[3].Value != int64(2) {
				return
			}
			filter := op.Children[6]
			if len(filter.Children) != 2 || filter.Children[0].Data.String() != "uid" || filter.Children[1].Data.String() != "alice" {
				status(ldap.ApplicationSearchResultDone, 0)
				continue
			}
			attrs := ber.NewSequence("")
			attribute := func(name, value string) {
				pair := ber.NewSequence("")
				pair.AppendChild(text(name))
				values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
				values.AppendChild(text(value))
				pair.AppendChild(values)
				attrs.AppendChild(pair)
			}
			searchCount++
			subject := d.subject
			if mode == "replaced" && searchCount == 2 {
				subject = uuid.NewString()
			}
			attribute("entryUUID", subject)
			if mode != "removed" {
				attribute("memberOf", testDirectoryGroup)
			}
			if mode == "disabled" {
				attribute("pwdAccountLockedTime", "000001010000Z")
			}
			send(ldap.ApplicationSearchResultEntry, text(dn), attrs)
			if mode == "ambiguous" {
				send(ldap.ApplicationSearchResultEntry, text("cn=duplicate,"+testDirectoryBase), attrs)
			}
			status(ldap.ApplicationSearchResultDone, 0)
		default:
			return
		}
	}
}

func TestFederationLDAP(t *testing.T) {
	f := federationAPI(t)
	d := newFixtureDirectory(t)
	login := store.DirectoryLogin{Username: "alice", Password: d.credential}
	c := store.IdentitySourceInput{Endpoint: d.endpoint, Directory: "openldap", BaseDN: testDirectoryBase, Account: testDirectoryReader, Secret: d.secret, CAPEM: d.ca, Enabled: true, Mappings: []store.GroupMapping{{Group: testDirectoryGroup, DomainID: f.domain.ID}}}
	bad := c
	bad.Endpoint = strings.Replace(c.Endpoint, "ldaps://", "ldap://", 1)
	f.request(t, "PUT", "/identity-sources/ldap", bad, 400)
	bad = c
	bad.CAPEM = ""
	if _, err := directoryProof(t.Context(), bad, login); err == nil {
		t.Fatal("accepted unknown TLS root")
	}
	id := f.configure(t, "ldap", c, d.subject)
	const path = "/auth/login/ldap"
	f.request(t, "POST", path, store.DirectoryLogin{Username: login.Username}, 400)
	f.request(t, "POST", path, store.DirectoryLogin{Username: login.Username, Password: "invalid"}, 401)
	d.mode.Store("ambiguous")
	f.request(t, "POST", path, login, 401)
	for _, mode := range []string{"removed", "disabled", "replaced"} {
		d.mode.Store("active")
		w := f.request(t, "POST", path, login, 200)
		if strings.Contains(w.Body.String(), d.credential) || strings.Contains(w.Body.String(), d.subject) {
			t.Fatal("directory secret in session")
		}
		cookie := testFederationCookie(t, w, "dnsmgr_session")
		p, err := f.Store.Session(t.Context(), cookie.Value)
		if err != nil || p.User.ID != id || p.Admin() {
			t.Fatalf("directory session: %v", err)
		}
		if ok, e := f.Store.CanDomain(t.Context(), p, f.domain.ID, "dns:read"); e != nil || !ok {
			t.Fatal("missing read permission")
		}
		if ok, e := f.Store.CanDomain(t.Context(), p, f.domain.ID, "dns:write"); e != nil || ok {
			t.Fatal("unexpected write permission")
		}
		d.mode.Store(mode)
		f.request(t, "POST", path, login, 401)
		if _, err = f.Store.Session(t.Context(), cookie.Value); err == nil {
			t.Fatalf("%s: session survived revocation", mode)
		}
	}
	d.mode.Store("active")
	w := f.request(t, "POST", path, login, 200)
	cookie := testFederationCookie(t, w, "dnsmgr_session")
	if _, err := f.Store.DB.Exec("UPDATE identity_bindings SET valid_until=? WHERE user_id=?", time.Now().Add(-time.Minute), id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Store.Session(t.Context(), cookie.Value); err == nil {
		t.Fatal("expired directory assertion accepted")
	}
	w = f.request(t, "POST", path, login, 200)
	cookie = testFederationCookie(t, w, "dnsmgr_session")
	d.mode.Store("stall")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := directoryProof(ctx, c, login); err == nil || time.Since(start) > time.Second {
		t.Fatal("directory timeout not enforced")
	}
	// Existing local login remains usable even with the directory offline.
	f.request(t, "POST", "/auth/login", map[string]string{"username": f.admin.Username, "password": "fixture-strong-password"}, 200)
	c.Version = 1
	c.Secret = ""
	c.Enabled = false
	f.request(t, "PUT", "/identity-sources/ldap", c, 200)
	if _, err := f.Store.Session(t.Context(), cookie.Value); err == nil {
		t.Fatal("disabled source left session live")
	}
	f.request(t, "POST", path, login, 503)
	f.request(t, "PUT", "/identity-sources/ldap", c, 409)
	c.Version = 2
	c.Endpoint = "ldaps://other.example.test"
	c.Secret = d.secret
	f.request(t, "PUT", "/identity-sources/ldap", c, 409)
}

func TestFederationActiveDirectory(t *testing.T) {
	raw := string([]byte{3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15})
	for _, tc := range []struct {
		flags  string
		active bool
	}{{"512", true}, {"514", false}, {"", false}} {
		entry := ldap.NewEntry("cn=user", map[string][]string{"objectGUID": {raw}, "userAccountControl": {tc.flags}})
		id, enabled := directorySubject(entry, "ad")
		if id != "00010203-0405-0607-0809-0a0b0c0d0e0f" || enabled != tc.active {
			t.Errorf("AD mismatch %s, %v", id, enabled)
		}
	}
}
