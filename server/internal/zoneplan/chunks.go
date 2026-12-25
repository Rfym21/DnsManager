package zoneplan

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"strconv"

	"github.com/dns-manager/dnsmgr/server/internal/providers/dns"
	"github.com/dns-manager/dnsmgr/server/internal/store"
)

const maxChunkBytes = 2 << 20

func chunkScope(id string, index int) string { return "zone-chunk:" + id + ":" + strconv.Itoa(index) }

func sealChunks(ctx context.Context, s *store.Store, id string, rows []dns.Record) ([]string, int64, error) {
	var chunks []string
	var size int64
	plainBytes := 0
	for start := 0; start < len(rows) || len(chunks) == 0; {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		end := min(start+256, len(rows))
		data, err := json.Marshal(rows[start:end])
		if err != nil {
			return nil, 0, errInvalid
		}
		for len(data) > maxChunkBytes && end-start > 1 {
			end = start + (end-start)/2
			data, err = json.Marshal(rows[start:end])
			if err != nil {
				return nil, 0, errInvalid
			}
		}
		plainBytes += len(data)
		if len(data) > maxChunkBytes || plainBytes > maxPlainBytes {
			return nil, 0, ErrCapacity
		}
		var buf bytes.Buffer
		writer, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if err != nil {
			return nil, 0, err
		}
		if _, err = writer.Write(data); err != nil {
			return nil, 0, err
		}
		if err = writer.Close(); err != nil {
			return nil, 0, err
		}
		enc, err := s.Box.Seal(chunkScope(id, len(chunks)), buf.Bytes())
		if err != nil {
			return nil, 0, err
		}
		size += int64(len(enc))
		chunks = append(chunks, enc)
		start = end
	}
	return chunks, size, nil
}

func readChunks(ctx context.Context, s *store.Store, snap *Snapshot, m manifest) error {
	rows, err := s.DB.QueryContext(ctx, "SELECT chunk_no,data_ciphertext FROM zone_snapshot_chunks WHERE snapshot_id=? ORDER BY chunk_no", m.Payload)
	if err != nil {
		return err
	}
	defer rows.Close()
	index, total := 0, 0
	result := make([]dns.Record, 0, m.Count)
	for rows.Next() {
		var number int
		var enc string
		if err := rows.Scan(&number, &enc); err != nil {
			return err
		}
		if number != index || index >= m.Chunks {
			return ErrIncomplete
		}
		compressed, err := s.Box.Open(chunkScope(m.Payload, index), enc)
		if err != nil {
			return store.ErrMasterKeyMismatch
		}
		reader, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return ErrIncomplete
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxChunkBytes+1))
		closeErr := reader.Close()
		total += len(data)
		if err != nil || closeErr != nil || len(data) > maxChunkBytes || total > maxPlainBytes {
			return ErrIncomplete
		}
		var batch []dns.Record
		if json.Unmarshal(data, &batch) != nil || len(result)+len(batch) > m.Count {
			return ErrIncomplete
		}
		result = append(result, batch...)
		index++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	digest, err := orderAndDigest(result)
	if err != nil || digest != m.Digest || index != m.Chunks || len(result) != m.Count {
		return ErrIncomplete
	}
	snap.Records = result
	return nil
}
