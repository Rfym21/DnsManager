// Package cluster observes a namespace with a separate, read-only Kubernetes identity.
package cluster

import "github.com/dns-manager/dnsmgr/server/internal/providers/dns"

// Credentials are encrypted with the policy ID and never returned in the REST model.
type Credentials struct {
	Token string `json:"token"`
	CAPEM string `json:"ca_pem"`
}

// Policy describes an immutable cluster, namespace and hosted-zone binding.
type Policy struct {
	ID             string      `json:"id"`
	DomainID       string      `json:"domain_id"`
	Zone           string      `json:"zone"`
	Name           string      `json:"name"`
	Endpoint       string      `json:"endpoint"`
	Namespace      string      `json:"namespace"`
	Suffix         string      `json:"suffix"`
	Mode           string      `json:"mode"`
	Version        int64       `json:"version"`
	LastScanAt     string      `json:"last_scan_at"`
	LastSyncAt     string      `json:"last_sync_at"`
	LastSyncPlanID string      `json:"last_sync_plan_id"`
	NextRunAt      string      `json:"next_run_at"`
	LastError      string      `json:"last_error"`
	ScanID         string      `json:"scan_id"`
	PlanID         string      `json:"plan_id"`
	JobID          string      `json:"job_id"`
	JobState       string      `json:"job_state"`
	Credentials    Credentials `json:"-"`
	OwnerID        string      `json:"-"`
	AccountID      string      `json:"-"`
	RemoteID       string      `json:"-"`
	SnapshotID     string      `json:"-"`
}

// Diff is the safe subset displayed to administrators. TXT values are never included.
type Diff struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	UID     string   `json:"uid"`
	Ingress string   `json:"ingress"`
	Kind    string   `json:"kind"`
	Reason  string   `json:"reason"`
	Desired []string `json:"desired"`
	Current []string `json:"current"`
}

// Entry retains the Service identities and verified DNS tuple inside the encrypted report.
type Entry struct {
	Diff
	Services string
	Record   dns.Record
}
