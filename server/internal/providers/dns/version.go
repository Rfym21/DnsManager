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

// API edits carry the fingerprint of the old row. Direct provider callers may
// pass its native timestamp instead, or omit the precondition entirely.
func matchesRecordVersion(current Record, expected string) bool {
	return expected == "" || current.Version == expected || RecordVersion(current) == expected
}
