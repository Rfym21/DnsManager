package automation

import (
	"context"
	"encoding/json"

	deployprovider "github.com/dns-manager/dnsmgr/server/internal/providers/deploy"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

const deploymentSubmitMarker = "_dnsmgr_submit"
const deploymentCompleteMarker = "_dnsmgr_complete"

// DeploymentVersion records the public chain and the account's destination
// revision independently of the leaf fingerprint and rotating credentials.
type DeploymentVersion struct {
	Chain       string `json:"chain_digest,omitempty"`
	Destination string `json:"destination_revision,omitempty"`
}

// Save records the inputs of a confirmed deployment alongside its receipts.
func (v DeploymentVersion) Save(info deployprovider.Info) {
	info["_dnsmgr_chain"] = v.Chain
	info["_dnsmgr_destination"] = v.Destination
}

func deployedVersion(info deployprovider.Info) DeploymentVersion {
	chain, _ := info["_dnsmgr_chain"].(string)
	destination, _ := info["_dnsmgr_destination"].(string)
	return DeploymentVersion{Chain: chain, Destination: destination}
}

type deploymentAccount struct {
	DeployAccountData
	Destination string `json:"_dnsmgr_destination"`
}

type deploymentCertificate struct {
	CertificateData
	LegacyChain string `json:"_dnsmgr_legacy_chain"`
}

func (r *Runner) deploymentDue(ctx context.Context, object store.Object) bool {
	var d DeploymentData
	if json.Unmarshal(object.Data, &d) != nil || !d.AutoDeploy || deploymentSubmissionPending(d.Info) {
		return false
	}
	certificate, err := r.Store.Object(ctx, d.CertificateID)
	var cert deploymentCertificate
	if err != nil || json.Unmarshal(certificate.Data, &cert) != nil || cert.Status != "issued" || cert.Fingerprint == "" {
		return false
	}
	if cert.Fingerprint != d.DeployedFingerprint {
		return true
	}
	previous := deployedVersion(d.Info)
	if previous.Chain == "" {
		// Do not replay legacy deployments on upgrade. Manual replacement
		// retains the pre-edit digest when the leaf itself did not change.
		previous.Chain = cert.LegacyChain
	}
	if previous.Chain != "" && previous.Chain != deployprovider.ChainDigest(cert.Fullchain) {
		return true
	}
	account, err := r.Store.Object(ctx, d.AccountID)
	var config deploymentAccount
	return err == nil && json.Unmarshal(account.Data, &config) == nil && config.Destination != previous.Destination
}

func deploymentClearMarkers(info deployprovider.Info) deployprovider.Info {
	copy := deployprovider.Info{}
	for key, value := range info {
		if key != deploymentSubmitMarker && key != deploymentCompleteMarker {
			copy[key] = value
		}
	}
	return copy
}
func deploymentPendingInfo(info deployprovider.Info, jobID, fingerprint string) deployprovider.Info {
	copy := deploymentClearMarkers(info)
	copy[deploymentSubmitMarker] = map[string]string{"job_id": jobID, "fingerprint": fingerprint}
	return copy
}

func (v DeploymentVersion) pendingInfo(info deployprovider.Info, jobID, fingerprint string) deployprovider.Info {
	copy := deploymentPendingInfo(info, jobID, fingerprint)
	marker := copy[deploymentSubmitMarker].(map[string]string)
	marker["chain_digest"] = v.Chain
	marker["destination_revision"] = v.Destination
	return copy
}
func deploymentCompleteInfo(info deployprovider.Info, jobID, fingerprint string) deployprovider.Info {
	copy := deploymentClearMarkers(info)
	copy[deploymentCompleteMarker] = map[string]string{"job_id": jobID, "fingerprint": fingerprint}
	return copy
}
func deploymentSubmissionPending(info deployprovider.Info) bool {
	_, exists := info[deploymentSubmitMarker]
	return exists
}
func deploymentCompletedResult(info deployprovider.Info, jobID, fingerprint string) map[string]any {
	var marker struct {
		JobID       string `json:"job_id"`
		Fingerprint string `json:"fingerprint"`
	}
	raw, _ := json.Marshal(info[deploymentCompleteMarker])
	if json.Unmarshal(raw, &marker) != nil || marker.JobID != jobID || marker.Fingerprint != fingerprint {
		return nil
	}
	return map[string]any{"fingerprint": fingerprint, "info": safeLogData(deploymentClearMarkers(info))}
}
func (r *Runner) clearDeploymentSubmission(ctx context.Context, object store.Object, job store.Job, info deployprovider.Info) error {
	clean := deploymentClearMarkers(info)
	// Leave the job marker intact until the cross-job object marker is cleared.
	if _, err := r.Store.SaveObjectRuntime(ctx, object, job, map[string]any{"info": clean}, "", nil); err != nil {
		return err
	}
	return r.Store.CheckpointJob(ctx, job, clean)
}
