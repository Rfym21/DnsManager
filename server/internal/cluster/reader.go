package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
)

var (
	// ErrInvalid indicates an unsafe or incomplete cluster configuration.
	ErrInvalid = errors.New("请检查策略名称、域后缀、命名空间、HTTPS 地址、令牌和 CA 证书")
	errList    = errors.New("集群读取未完成，请检查网络、证书、命名空间、只读权限和资源数量")
	label      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	bearer     = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
)

func client(p Policy) (*http.Client, error) {
	u, err := url.Parse(p.Endpoint)
	if err != nil || len(p.Endpoint) > 512 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(p.Endpoint, "?#%") || strings.HasSuffix(u.Host, ":") || !label.MatchString(p.Namespace) || len(p.Credentials.Token) > 16384 || !bearer.MatchString(p.Credentials.Token) {
		return nil, ErrInvalid
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return nil, ErrInvalid
		}
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca := p.Credentials.CAPEM; ca != "" {
		roots := x509.NewCertPool()
		if len(ca) > 65536 || strings.Contains(ca, "PRIVATE KEY") || !roots.AppendCertsFromPEM([]byte(ca)) {
			return nil, ErrInvalid
		}
		cfg.RootCAs = roots
	}
	// Kubernetes often uses a private IP. Require an explicit CA for local tunnels
	// and reject link-local metadata addresses even after DNS resolution.
	allowed := func(ip net.IP) bool { return ip.IsGlobalUnicast() || (ip.IsLoopback() && cfg.RootCAs != nil) }
	if ip := net.ParseIP(u.Hostname()); ip != nil && !allowed(ip) {
		return nil, ErrInvalid
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
		host, _, e := net.SplitHostPort(addr)
		if e != nil || !allowed(net.ParseIP(host)) {
			return ErrInvalid
		}
		return nil
	}}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: cfg, TLSHandshakeTimeout: 5 * time.Second, MaxResponseHeaderBytes: 65536}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

type metadata struct {
	Name, Namespace, UID, ResourceVersion, Continue string
	Annotations                                     map[string]string
	DeletionTimestamp                               *string
}
type address struct{ IP, Hostname string }
type status struct{ LoadBalancer struct{ Ingress []address } }
type rule struct {
	Host string
	HTTP struct {
		Paths []struct {
			Backend struct{ Service struct{ Name string } }
		}
	}
}
type resource struct {
	Kind     string
	Metadata metadata
	Spec     struct {
		Rules []rule
		Type  string
	}
	Status status
}

type reader struct {
	policy    Policy
	http      *http.Client
	remaining int64
	services  map[string]resource
}

func (r *reader) get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.policy.Endpoint+path, nil)
	if err != nil {
		return errList
	}
	req.Header.Set("Authorization", "Bearer "+r.policy.Credentials.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := r.http.Do(req)
	if err != nil {
		return errList
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errList
	}
	limit := min(r.remaining, 4<<20)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	r.remaining -= int64(len(raw))
	if err != nil || int64(len(raw)) > limit || json.Unmarshal(raw, dst) != nil {
		return errList
	}
	return nil
}

func (r *reader) list(ctx context.Context) ([]resource, error) {
	path := "/apis/networking.k8s.io/v1/namespaces/" + r.policy.Namespace + "/ingresses?limit=200"
	next, version := "", ""
	seen := map[string]bool{}
	var result []resource
	for i := 0; i < 20; i++ {
		var page struct {
			Kind     string
			Metadata metadata
			Items    []resource
		}
		if err := r.get(ctx, path+next, &page); err != nil {
			return nil, err
		}
		if page.Kind != "IngressList" || page.Items == nil || page.Metadata.ResourceVersion == "" || (i > 0 && page.Metadata.ResourceVersion != version) || len(result)+len(page.Items) > 4000 {
			return nil, errList
		}
		version = page.Metadata.ResourceVersion
		for _, item := range page.Items {
			m := item.Metadata
			name, e := dns.CanonicalName(m.Name)
			if e != nil || name != m.Name || m.UID == "" || len(m.UID) > 128 || m.Namespace != r.policy.Namespace || seen[m.Name] || seen["uid:"+m.UID] {
				return nil, errList
			}
			seen[m.Name] = true
			seen["uid:"+m.UID] = true
			result = append(result, item)
		}
		if page.Metadata.Continue == "" {
			return result, nil
		}
		if len(page.Metadata.Continue) > 8192 {
			return nil, errList
		}
		next = "&continue=" + url.QueryEscape(page.Metadata.Continue)
	}
	return nil, errList
}

func (r *reader) service(ctx context.Context, name string) (resource, error) {
	if svc, ok := r.services[name]; ok {
		return svc, nil
	}
	var svc resource
	if !label.MatchString(name) || len(r.services) >= 500 {
		return svc, errList
	}
	if err := r.get(ctx, "/api/v1/namespaces/"+r.policy.Namespace+"/services/"+name, &svc); err != nil {
		return svc, err
	}
	m := svc.Metadata
	if svc.Kind != "Service" || m.Name != name || m.Namespace != r.policy.Namespace || len(m.UID) > 128 || m.UID == "" || m.DeletionTimestamp != nil {
		return svc, errList
	}
	r.services[name] = svc
	return svc, nil
}

func external(m metadata) bool {
	for k := range m.Annotations {
		if strings.HasPrefix(k, "external-dns.alpha.kubernetes.io/") || strings.HasPrefix(k, "external-dns.kubernetes.io/") {
			return true
		}
	}
	return false
}

func (r *reader) resolve(ctx context.Context, ing resource, rule rule, base Entry) ([]Entry, error) {
	blocked := func(kind, reason string) ([]Entry, error) {
		base.Kind = kind
		base.Reason = reason
		return []Entry{base}, nil
	}
	if ing.Metadata.DeletionTimestamp != nil {
		return blocked("waiting", "Ingress 正在删除，保留 DNS")
	}
	if external(ing.Metadata) {
		return blocked("conflict", "Ingress 声明由外部 DNS 控制器管理")
	}
	refs := []string{}
	addresses := ing.Status.LoadBalancer.Ingress
	var service resource
	for _, path := range rule.HTTP.Paths {
		name := path.Backend.Service.Name
		if name == "" {
			return blocked("conflict", "后端不是可识别的 Service")
		}
		svc, err := r.service(ctx, name)
		if err != nil {
			return nil, err
		}
		if external(svc.Metadata) {
			return blocked("conflict", "Service 声明由外部 DNS 控制器管理")
		}
		refs = append(refs, name+":"+svc.Metadata.UID)
		service = svc
	}
	slices.Sort(refs)
	refs = slices.Compact(refs)
	base.Services = strings.Join(refs, ",")
	if len(addresses) == 0 && len(refs) == 1 && ing.Metadata.Annotations["dnsmgr.io/use-service-address"] == "true" && service.Spec.Type == "LoadBalancer" {
		addresses = service.Status.LoadBalancer.Ingress
	}
	if len(addresses) == 0 {
		return blocked("waiting", "负载均衡地址尚未就绪")
	}
	if len(addresses) > 128 {
		return blocked("conflict", "负载均衡地址数量超过支持范围")
	}
	values := map[string][]string{}
	for _, a := range addresses {
		if a.IP != "" && a.Hostname == "" {
			ip, e := netip.ParseAddr(a.IP)
			if e != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
				return blocked("conflict", "无效的负载均衡 IP")
			}
			ip = ip.Unmap()
			typ := "AAAA"
			if ip.Is4() {
				typ = "A"
			}
			values[typ] = append(values[typ], ip.String())
		} else if a.Hostname != "" && a.IP == "" {
			host, e := dns.CanonicalName(a.Hostname)
			if e != nil || host == base.Name || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
				return blocked("conflict", "无效的负载均衡主机名")
			}
			values["CNAME"] = append(values["CNAME"], host)
		} else {
			return blocked("conflict", "无法唯一判断负载均衡地址类型")
		}
	}
	if len(values) > 1 && len(values["CNAME"]) > 0 {
		return blocked("conflict", "CNAME 不能与地址记录并存")
	}
	var out []Entry
	for _, typ := range []string{"A", "AAAA", "CNAME"} {
		if vals := values[typ]; len(vals) > 0 {
			slices.Sort(vals)
			row := base
			row.Type = typ
			row.Desired = slices.Compact(vals)
			if len(row.Desired) > 1 {
				row.Kind = "conflict"
				row.Reason = "首版仅支持每种类型一个地址"
			}
			out = append(out, row)
		}
	}
	return out, nil
}

func within(name, suffix string) bool { return name == suffix || strings.HasSuffix(name, "."+suffix) }

// Read performs one bounded, consistent full list and gets only referenced Services.
// Partial data and dangling references invalidate the entire observation.
func Read(ctx context.Context, p Policy) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := client(p)
	if err != nil {
		return nil, err
	}
	defer c.CloseIdleConnections()
	r := reader{policy: p, http: c, remaining: 16 << 20, services: map[string]resource{}}
	list, err := r.list(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string][]Entry{}
	names := []string{}
	for _, ing := range list {
		for _, rule := range ing.Spec.Rules {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			name, e := dns.CanonicalName(rule.Host)
			if e != nil || strings.Contains(name, "*") || name == p.Zone || !within(name, p.Suffix) || !within(name, p.Zone) {
				continue
			}
			base := Entry{Diff: Diff{Name: name, Ingress: ing.Metadata.Name, UID: ing.Metadata.UID, Desired: []string{}, Current: []string{}}}
			if _, duplicate := seen[name]; duplicate {
				base.Kind = "conflict"
				base.Reason = "多个 Ingress 规则声明同一主机"
				seen[name] = []Entry{base}
				continue
			}
			if len(names) >= 4000 {
				return nil, errList
			}
			rows, e := r.resolve(ctx, ing, rule, base)
			if e != nil {
				return nil, e
			}
			seen[name] = rows
			names = append(names, name)
		}
	}
	slices.Sort(names)
	result := []Entry{}
	for _, name := range names {
		result = append(result, seen[name]...)
	}
	return result, nil
}
