package store

func init() {
	registerApplicationTable(901, "dns_plans", []string{"id"}, map[string]string{"data_ciphertext": "dns-plan"})
	registerApplicationTable(902, "dns_plan_items", []string{"plan_id", "group_key"}, map[string]string{"data_ciphertext": "dns-plan-item"})
}
