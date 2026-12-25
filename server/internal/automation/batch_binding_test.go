package automation

import (
	"testing"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func TestBatchBindingPreservesDestination(t *testing.T) {
	d := store.Domain{ID: "test", AccountID: "account", Provider: "cloudflare", ProviderDomainID: "remote-zone", ASCIIName: "example.test"}
	expected := store.BatchTargetBinding(d)
	d.Remark = "display only"
	if verifyBatchBinding(d, expected) != nil || verifyBatchBinding(d, "") != nil {
		t.Fatal("rejected cosmetic change or older payload")
	}
	d.ProviderDomainID = "other-zone"
	if verifyBatchBinding(d, expected) == nil {
		t.Fatal("accepted a different zone")
	}
	d.ProviderDomainID = "remote-zone"
	d.AccountID = "changed-account"
	if verifyBatchBinding(d, expected) == nil {
		t.Fatal("accepted a different account")
	}
}
