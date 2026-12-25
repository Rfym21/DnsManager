package dns

import (
	"context"
	"strconv"
)

// ListSnapshotRecords requests a complete page. For APIs whose compatibility
// listing maps missing totals to zero, require an explicit response envelope
// before interpreting a successful HTTP request as an empty zone.
func ListSnapshotRecords(ctx context.Context, p Provider, o ListOptions) (RecordPage, error) {
	switch v := p.(type) {
	case *cloudflare:
		return v.listRecords(ctx, o, true)
	case *rpcProvider:
		return v.listRecords(ctx, o, true)
	case *route53:
		// ListRecords omits policy and alias RRsets. Never present its
		// filtered subset as a complete zone, even after repeated reads.
		sets, err := v.readSets(ctx, true)
		if err != nil {
			return RecordPage{}, err
		}
		var records []Record
		for _, set := range sets {
			if set.Alias != nil || set.Identifier != "" || len(set.Values) == 0 {
				return RecordPage{}, ErrCapability
			}
			for _, value := range set.Values {
				records = append(records, v.normalize(set, value))
			}
		}
		return recordPage(records, o), nil
	default:
		return p.ListRecords(ctx, o)
	}
}

func hasPageData(result map[string]any, key string, info map[string]any, field string) bool {
	raw, ok := result[key].([]any)
	n, err := strconv.Atoi(str(info, field))
	return ok && err == nil && n >= 0 && len(arr(result, key)) == len(raw)
}
