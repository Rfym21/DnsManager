package httpapi

import (
	"maps"
	"slices"
)

// MCPToolMetadata describes a public tool declaration without any principal or request data.
type MCPToolMetadata struct {
	Name, Scope string
	Actions     []string
}

// MCPToolInventory returns all declarations for offline documentation, before access filtering.
func MCPToolInventory() []MCPToolMetadata {
	var descriptors []MCPToolMetadata
	for _, tool := range mcpTools() {
		descriptors = append(descriptors, MCPToolMetadata{tool.name, tool.scope, slices.Sorted(maps.Keys(tool.actions))})
	}
	return descriptors
}
