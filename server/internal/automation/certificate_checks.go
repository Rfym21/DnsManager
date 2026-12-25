package automation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	deployprovider "github.com/dns-manager/dnsmgr/server/internal/providers/deploy"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// DeploymentCheckView keeps the provider receipt separate from TLS observations.
type DeploymentCheckView struct {
	CertificateCheckPolicy
	CertificateCheckResult
	DeploymentID  string                   `json:"deployment_id"`
	Active        bool                     `json:"active"`
	ReceiptStatus string                   `json:"receipt_status"`
	History       []CertificateCheckResult `json:"history,omitempty"`
}

// CertificateCheckResult is a projection with no deployment credentials, certificate material or job payloads.
type CertificateCheckResult struct {
	ReceiptID           string        `json:"receipt_id"`
	ReceiptAt           *time.Time    `json:"receipt_at,omitempty"`
	TargetVersion       int64         `json:"target_version"`
	CheckID             string        `json:"check_id,omitempty"`
	JobID               string        `json:"job_id,omitempty"`
	Status              string        `json:"status"`
	ExpectedFingerprint string        `json:"expected_fingerprint,omitempty"`
	ExpectedChain       string        `json:"expected_chain,omitempty"`
	CheckedAt           *time.Time    `json:"checked_at,omitempty"`
	NextRunAt           *time.Time    `json:"next_run_at,omitempty"`
	GraceUntil          *time.Time    `json:"grace_until,omitempty"`
	Endpoints           []TLSEndpoint `json:"endpoints,omitempty"`
}

type savedCheckPolicy struct {
	CertificateCheckPolicy
	OwnerID        string
	Submission     *store.JobSubmission
	ExcludeReceipt string
	OpenAlert      bool
}

type certificateCheck struct {
	CertificateCheckResult
	Policy    CertificateCheckPolicy
	Alerted   bool
	Recovered bool
}

type deploymentCheckState struct {
	savedCheckPolicy
	deployment store.Object
	data       struct {
		DeploymentData
		ReceiptID             string `json:"deployment_job_id"`
		DeployedCertificateID string `json:"deployed_certificate_id"`
	}
	domains       []string
	receiptStatus string
	check         certificateCheck
	jobState      string
}

func (state *deploymentCheckState) validReceipt() bool {
	return state.receiptStatus == "confirmed" || state.receiptStatus == "legacy"
}

func (state *deploymentCheckState) mayProbe() bool {
	return state.Enabled && state.deployment.Active && state.validReceipt() && state.check.TargetVersion == state.deployment.ConfigVersion && state.check.Policy.Version == state.Version
}

func readCheckPolicy(ctx context.Context, s *store.Store, id string) (savedCheckPolicy, error) {
	var policy savedCheckPolicy
	var cipher string
	err := s.DB.QueryRowContext(ctx, "SELECT policy_ciphertext FROM certificate_check_policies WHERE deployment_id=?", id).Scan(&cipher)
	if errors.Is(err, sql.ErrNoRows) {
		policy.Mode = "strict"
		policy.Port = 443
		policy.GraceMinutes = 15
		return policy, nil
	}
	if err != nil {
		return policy, err
	}
	err = s.Decrypt("certificate-check-policy:"+id, cipher, &policy)
	return policy, err
}

func deploymentCheck(ctx context.Context, s *store.Store, id string) (deploymentCheckState, error) {
	var st deploymentCheckState
	obj, err := s.Object(ctx, id)
	if err != nil {
		return st, err
	}
	if obj.Kind != "deployments" {
		return st, sql.ErrNoRows
	}
	st.deployment = obj
	if err = json.Unmarshal(obj.Data, &st.data); err != nil {
		return st, err
	}
	if st.savedCheckPolicy, err = readCheckPolicy(ctx, s, id); err != nil {
		return st, err
	}
	d := st.data
	if !d.LastRun.IsZero() && d.DeployedFingerprint != "" {
		if d.ReceiptID == "" {
			st.data.ReceiptID = fmt.Sprintf("legacy-%d", d.LastRun.UnixNano())
		}
	} else {
		st.data.ReceiptID = ""
	}
	receipt := CertificateCheckResult{ReceiptID: st.data.ReceiptID, TargetVersion: obj.ConfigVersion, Status: "waiting"}
	version := deployedVersion(d.Info)
	if receipt.ReceiptID != "" {
		receipt.ReceiptAt = &d.LastRun
		receipt.ExpectedFingerprint = d.DeployedFingerprint
		receipt.ExpectedChain = version.Chain
	}
	st.receiptStatus = "missing"
	if receipt.ReceiptID != "" {
		st.receiptStatus = "outdated"
	}
	if deploymentSubmissionPending(d.Info) {
		st.receiptStatus = "pending"
	}
	// An abandoned or partially acknowledged request may only have a job
	// checkpoint. Never interpret that request as a confirmed TLS generation.
	var unresolved int
	if err = s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE kind='deployments' AND resource_id=? AND state IN ('partial','unknown')", id).Scan(&unresolved); err != nil {
		return st, err
	}
	if unresolved > 0 {
		st.receiptStatus = "pending"
	}
	// Read only the public fields needed to identify the deployed generation.
	certificate, err := s.Object(ctx, d.CertificateID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	if certificate.Kind == "certificates" {
		var cert struct {
			Domains     []string `json:"domains"`
			Status      string   `json:"status"`
			Fingerprint string   `json:"fingerprint"`
			Fullchain   string   `json:"fullchain"`
			LegacyChain string   `json:"_dnsmgr_legacy_chain"`
		}
		if err = json.Unmarshal(certificate.Data, &cert); err != nil {
			return st, err
		}
		st.domains = cert.Domains
		if st.receiptStatus == "outdated" && cert.Status == "issued" && cert.Fingerprint == d.DeployedFingerprint && (d.DeployedCertificateID == "" || d.DeployedCertificateID == d.CertificateID) {
			account, e := s.Object(ctx, d.AccountID)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return st, e
			}
			var a struct {
				Destination string `json:"_dnsmgr_destination"`
			}
			if account.Kind == "deploy_accounts" && json.Unmarshal(account.Data, &a) == nil && version.Destination == a.Destination {
				chain := deployprovider.ChainDigest(cert.Fullchain)
				if version.Chain == chain && d.ReceiptID != "" {
					st.receiptStatus = "confirmed"
				} else if version.Chain == chain || version.Chain == "" && (cert.LegacyChain == "" || cert.LegacyChain == chain) {
					st.receiptStatus = "legacy"
				}
			}
		}
	}
	st.check = certificateCheck{CertificateCheckResult: receipt, Policy: st.CertificateCheckPolicy}
	if receipt.ReceiptID == "" || st.Version == 0 {
		return st, nil
	}
	var cid, cipher string
	err = s.DB.QueryRowContext(ctx, `SELECT c.id,c.data_ciphertext,COALESCE(j.state,'') FROM certificate_checks c LEFT JOIN jobs j ON j.id=c.job_id
 WHERE c.deployment_id=? AND c.receipt_id=? AND c.policy_version=?`, id, receipt.ReceiptID, st.Version).Scan(&cid, &cipher, &st.jobState)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	// Decode into a zero value so that omitted fields are not inherited from a later receipt.
	st.check = certificateCheck{}
	err = s.Decrypt("certificate-check:"+cid, cipher, &st.check)
	return st, err
}

func checkJobStatus(result CertificateCheckResult, jobState string) CertificateCheckResult {
	switch jobState {
	case "cancelled":
		result.Status = "cancelled"
		result.NextRunAt = nil
	case "failed", "unknown":
		result.Status = "failed"
		result.NextRunAt = nil
	case "queued", "running":
		result.Status = "queued"
	}
	return result
}

// DeploymentChecks returns current evidence and the last ten historical rounds.
// The caller must authorize the administrator before requesting this view.
func DeploymentChecks(ctx context.Context, s *store.Store, id string) (DeploymentCheckView, error) {
	st, err := deploymentCheck(ctx, s, id)
	if err != nil {
		return DeploymentCheckView{}, err
	}
	view := DeploymentCheckView{CertificateCheckPolicy: st.CertificateCheckPolicy, DeploymentID: id, Active: st.deployment.Active, ReceiptStatus: st.receiptStatus, CertificateCheckResult: checkJobStatus(st.check.CertificateCheckResult, st.jobState)}
	if !view.Enabled {
		view.Status = "disabled"
	} else if !view.Active || view.ReceiptStatus == "outdated" || view.TargetVersion != st.deployment.ConfigVersion {
		view.Status = "stale"
	} else if !st.validReceipt() {
		view.Status = "waiting"
	}
	if !st.mayProbe() {
		view.NextRunAt = nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT c.id,c.data_ciphertext,COALESCE(j.state,'') FROM certificate_checks c LEFT JOIN jobs j ON j.id=c.job_id
 WHERE c.deployment_id=? AND c.id<>? ORDER BY c.created_at DESC,c.id DESC LIMIT 10`, id, view.CheckID)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, cipher, jobState string
		if err = rows.Scan(&cid, &cipher, &jobState); err != nil {
			return view, err
		}
		var old certificateCheck
		if err = s.Decrypt("certificate-check:"+cid, cipher, &old); err != nil {
			return view, err
		}
		result := checkJobStatus(old.CertificateCheckResult, jobState)
		if result.Status == "queued" || result.Status == "propagating" {
			result.Status = "stale"
			result.NextRunAt = nil
		}
		view.History = append(view.History, result)
	}
	return view, rows.Err()
}

// ConfigureDeploymentChecks updates only the independent policy. Enabling does
// not schedule past receipts. They can be rechecked explicitly by an admin.
func ConfigureDeploymentChecks(ctx context.Context, s *store.Store, p store.Principal, id string, in CertificateCheckPolicy) (DeploymentCheckView, error) {
	var empty DeploymentCheckView
	if !p.Admin() || !p.AllowsScope("admin") {
		return empty, store.ErrForbidden
	}
	unlock, err := s.LockResources(ctx, []string{"object:" + id})
	if err != nil {
		return empty, err
	}
	defer unlock()
	st, err := deploymentCheck(ctx, s, id)
	if err != nil {
		return empty, err
	}
	if st.Version != in.Version {
		return empty, store.ErrConflict
	}
	if in.Enabled {
		if err = in.normalize(st.domains); err != nil {
			return empty, err
		}
	} else {
		in = st.CertificateCheckPolicy
		in.Enabled = false
	}
	in.Version++
	policy := savedCheckPolicy{CertificateCheckPolicy: in, OwnerID: p.User.ID, Submission: store.Submission(p), ExcludeReceipt: st.data.ReceiptID}
	enc, err := s.Encrypt("certificate-check-policy:"+id, policy)
	if err != nil {
		return empty, err
	}
	if st.Version == 0 {
		_, err = s.DB.ExecContext(ctx, "INSERT INTO certificate_check_policies(deployment_id,version,enabled,seen_version,policy_ciphertext) VALUES(?,?,?,?,?)", id, in.Version, in.Enabled, st.deployment.Version, enc)
	} else {
		var result sql.Result
		result, err = s.DB.ExecContext(ctx, "UPDATE certificate_check_policies SET version=?,enabled=?,seen_version=?,policy_ciphertext=? WHERE deployment_id=? AND version=?", in.Version, in.Enabled, st.deployment.Version, enc, id, st.Version)
		if err == nil {
			if n, _ := result.RowsAffected(); n != 1 {
				return empty, store.ErrConflict
			}
		}
	}
	if err != nil {
		return empty, err
	}
	return DeploymentChecks(ctx, s, id)
}
