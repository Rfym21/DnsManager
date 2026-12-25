package store

func init() {
	registerApplicationTable(1201, "certificate_workflows", nil, nil)
	registerApplicationTable(1202, "certificate_workflow_runs", nil, nil)
}
