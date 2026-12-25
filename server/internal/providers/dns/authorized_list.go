package dns

// VisibleRecordPage applies local filters and pagination to pre-authorized
// records. This deliberately drops the original provider pagination metadata.
func VisibleRecordPage(records []Record, opts ListOptions) RecordPage {
	opts = normalizedOptions(opts)
	if opts.Page > len(records)/opts.PageSize+1 {
		opts.Page = len(records)/opts.PageSize + 2
	}
	return recordPage(records, opts)
}
