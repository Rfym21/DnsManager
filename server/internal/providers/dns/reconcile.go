package dns

import (
	"context"
	"errors"
	"slices"
)

// DesiredEqual compares the complete public DNS tuple, including RRsets and
// optional priorities. Provider-generated IDs and version metadata are excluded.
func DesiredEqual(a, b Record) bool {
	line := func(v string) string {
		if v == "" {
			return "default"
		}
		return v
	}
	values := func(r Record) []string {
		v := slices.Clone(r.Values)
		if len(v) == 0 {
			v = []string{r.Value}
		}
		slices.Sort(v)
		return slices.Compact(v)
	}
	number := func(v *int) int {
		if v == nil {
			return 0
		}
		return *v
	}
	return a.Name == b.Name && a.Type == b.Type && slices.Equal(values(a), values(b)) && line(a.Line) == line(b.Line) && a.TTL == b.TTL && a.Enabled == b.Enabled && a.Proxied == b.Proxied && number(a.Priority) == number(b.Priority) && number(a.Weight) == number(b.Weight) && a.Remark == b.Remark
}

// ObserveMutation never writes. Exactly one complete matching record is needed
// to confirm a create/update whose provider ID may change with its value.
func ObserveMutation(ctx context.Context, p Provider, operation string, desired Record) (Record, bool, error) {
	zoneTTL := p.Descriptor().Capabilities.ZoneTTL
	if provider, ok := p.(*dynadot); ok {
		// Match the DNS tuple the provider would write, including canonical names.
		if prepared, err := provider.prepareRecord(desired); err == nil {
			row := prepared.publicRecord(provider.zoneName, desired.TTL, 0)
			desired.Name, desired.Type, desired.Value = row.Name, row.Type, row.Value
			if len(desired.Values) == 1 {
				desired.Values = []string{row.Value}
			}
		}
	}
	matchesDesired := func(current Record) bool {
		target := desired
		if zoneTTL && desired.TTL == 1 {
			target.TTL = current.TTL
		}
		return DesiredEqual(current, target)
	}
	if operation != "create" {
		current, err := p.GetRecord(ctx, desired.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return Record{}, false, err
		}
		switch operation {
		case "delete":
			return current, errors.Is(err, ErrNotFound), nil
		case "enable", "disable":
			return current, err == nil && current.Enabled == (operation == "enable"), nil
		case "remark":
			return current, err == nil && current.Remark == desired.Remark, nil
		case "update":
			if err == nil && matchesDesired(current) {
				return current, true, nil
			}
			if err == nil {
				return current, false, nil
			} // An old tuple still exists; a new match alone cannot confirm a rename.
		default:
			return Record{}, false, errors.New("unknown DNS mutation")
		}
	}
	var found Record
	matches := 0
	for page := 1; page <= 100; page++ {
		rows, err := p.ListRecords(ctx, ListOptions{Name: desired.Name, Type: desired.Type, Page: page, PageSize: 100})
		if err != nil {
			return Record{}, false, err
		}
		for _, r := range rows.Rows {
			if matchesDesired(r) {
				matches++
				found = r
			}
		}
		if len(rows.Rows) < 100 || (rows.Total > 0 && page*100 >= rows.Total) {
			return found, matches == 1, nil
		}
	}
	return Record{}, false, errors.New("record scan limit exceeded")
}
