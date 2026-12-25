package store

import "sort"

// Keep FK parents before children regardless of the order of the Go files.
// The same metadata drives startup validation and offline backup verification.
var featureTables = make(map[int]string)

func registerApplicationTable(order int, name string, ids []string, encrypted map[string]string) {
	if name == "" || order <= 0 || featureTables[order] != "" || len(encrypted) > 0 && len(ids) == 0 {
		panic("invalid table registration: " + name)
	}
	for _, existing := range ApplicationTables() {
		if existing == name {
			panic("duplicate table registration: " + name)
		}
	}
	featureTables[order] = name
	if len(encrypted) > 0 {
		encryptedTables[name] = encryptedTable{ids: ids, fields: encrypted}
	}
}

func appendFeatureTables(tables []string) []string {
	indices := make([]int, 0, len(featureTables))
	for index := range featureTables {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		tables = append(tables, featureTables[index])
	}
	return tables
}
