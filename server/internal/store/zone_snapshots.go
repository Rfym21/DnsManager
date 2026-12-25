package store

func init() {
	registerApplicationTable(801, "zone_snapshot_payloads", nil, nil)
	registerApplicationTable(802, "zone_snapshot_chunks", []string{"snapshot_id", "chunk_no"}, map[string]string{"data_ciphertext": "zone-chunk"})
	registerApplicationTable(803, "zone_snapshots", []string{"id"}, map[string]string{"manifest_ciphertext": "zone-manifest"})
	registerApplicationTable(804, "zone_snapshot_refs", nil, nil)
}
