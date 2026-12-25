package automation

import (
	"errors"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// Older payloads predate target binding. New batches are frozen to the
// reviewed account and remote zone, including on a later job retry.
func verifyBatchBinding(d store.Domain, expected string) error {
	if expected != "" && expected != store.BatchTargetBinding(d) {
		return errors.New("域名或平台账户绑定已变化，请重新提交批次")
	}
	return nil
}
