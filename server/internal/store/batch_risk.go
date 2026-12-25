package store

import (
	"encoding/json"

	"github.com/dns-manager/dnsmgr/server/internal/cryptobox"
)

func init() {
	registerApplicationTable(1901, "dns_batch_reservations", []string{"id"}, map[string]string{"impact_ciphertext": "batch-impact"})
}

// BatchTargetBinding fingerprints the remote destination, excluding cosmetic edits.
func BatchTargetBinding(d Domain) string {
	b, _ := json.Marshal([]string{d.ID, d.AccountID, d.Provider, d.ProviderDomainID, d.ASCIIName})
	return cryptobox.Hash(string(b))
}
