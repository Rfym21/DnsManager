package store

func init() {
	registerApplicationTable(1001, "zone_history_policies", nil, nil)
	registerApplicationTable(1002, "zone_history_alerts", []string{"id"}, map[string]string{"group_ciphertext": "zone-alert"})
	registerApplicationTable(1003, "zone_history_checks", []string{"snapshot_id"}, map[string]string{"checks_ciphertext": "zone-checks"})
}
