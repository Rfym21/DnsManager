package store

func init() {
	registerApplicationTable(1701, "cluster_sync_policies", []string{"id"}, map[string]string{"config_ciphertext": "cluster-config", "report_ciphertext": "cluster-report"})
	registerApplicationTable(1702, "cluster_record_owners", []string{"domain_id", "group_key"}, map[string]string{"data_ciphertext": "cluster-owner"})
}
