package store

func init() {
	registerApplicationTable(1101, "certificate_check_policies", []string{"deployment_id"}, map[string]string{"policy_ciphertext": "certificate-check-policy"})
	registerApplicationTable(1102, "certificate_checks", []string{"id"}, map[string]string{"data_ciphertext": "certificate-check"})
}
