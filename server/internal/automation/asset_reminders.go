package automation

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dns-manager/dnsmgr/server/internal/notifications"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

func init() { registerSchedule((*Runner).assetReminders) }

func (r *Runner) assetReminders(ctx context.Context) error {
	if !store.AssetsEnabled() {
		return nil
	}
	enabled, err := r.Store.AssetRemindersEnabled(ctx)
	if err != nil || !enabled {
		return err
	}
	var site struct {
		Timezone string `json:"timezone"`
	}
	if err = r.Store.Setting(ctx, "site", &site); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if site.Timezone == "" {
		site.Timezone = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(site.Timezone)
	if err != nil {
		return err
	}
	release, err := r.Store.LockResources(ctx, []string{store.AssetLedgerLock})
	if err != nil {
		return err
	}
	defer release()
	// Recheck after acquiring the same lock used to freeze the ledger.
	enabled, err = r.Store.AssetRemindersEnabled(ctx)
	if err != nil || !enabled {
		return err
	}
	tx, err := r.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	today := time.Now().In(loc).Format(time.DateOnly)
	rows, err := tx.QueryContext(ctx, "SELECT id FROM asset_bills WHERE reminded=FALSE AND remind_on>'' AND remind_on<=? ORDER BY remind_on,id LIMIT 50 FOR UPDATE SKIP LOCKED", today)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		// Channels can be shared by teams without permission to see asset data.
		message := notifications.Message{Title: "续费账单提醒", Body: "有待核对的续费账单，请管理员登录「资产与成本」查看。", Event: "asset.bill_due", ResourceID: id}
		if err = r.Store.QueueBusinessEventTx(ctx, tx, "asset-bill:"+id, message); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE asset_bills SET reminded=TRUE,updated_at=UTC_TIMESTAMP(6) WHERE id=?", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
