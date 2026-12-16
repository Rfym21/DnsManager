package dns

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// RecordVersion fingerprints a platform record without its own version field.
func RecordVersion(record Record) string {
	record.Version = ""
	raw, _ := json.Marshal(record)
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
