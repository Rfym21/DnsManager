// Command platform-evidence generates the offline platform matrix and matching web data.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func build(root string) (catalog, error) {
	entries, err := inventory()
	if err != nil {
		return catalog{}, err
	}
	if err := checkInventory(entries); err != nil {
		return catalog{}, err
	}
	for _, b := range observations {
		if err := attach(root, entries, b); err != nil {
			return catalog{}, err
		}
	}
	// Keep the declaration review baseline stable across subsequent releases.
	return catalog{Date: "2026-12-25", Version: "2.3.3-dev", Platforms: entries}, nil
}

func evidenceLink(e *evidence) string {
	if e == nil {
		return "未验证"
	}
	file, name, _ := strings.Cut(e.Source, "#")
	if name == "" {
		name = "联调记录"
	}
	return fmt.Sprintf("[%s](../%s)<br>%s · v%s", name, file, e.Date, e.Version)
}

func markdown(data catalog) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "# 平台能力与验证矩阵\n\n声明核对日期 %s · v%s。由 `go run ./cmd/platform-evidence --write` 生成。参阅[证据口径与维护说明](platform-evidence.md)。\n\n", data.Date, data.Version)
	fmt.Fprintln(&out, "每行列出已声明的操作。同一行的操作共享验证证据，未验证表示该等级尚无登记依据。模拟环境中的写入不代表真实写入。")
	for _, category := range categories {
		fmt.Fprintf(&out, "\n## %s（%d）\n\n", category.name, category.count)
		fmt.Fprintln(&out, "| 平台 / 标识 | 声明操作 | 模拟测试 | 真实只读 | 真实写入 |\n|---|---|---|---|---|")
		for _, p := range data.Platforms {
			if p.Kind != category.kind {
				continue
			}
			title := "`" + p.ID + "`"
			if p.Name != p.ID {
				title = p.Name + "<br>" + title
			}
			if p.Note != "" {
				title += "<br>" + p.Note
			}
			var order []string
			groups := map[string][]string{}
			for _, op := range p.Operations {
				proof := strings.Join([]string{evidenceLink(op.Mock), evidenceLink(op.Read), evidenceLink(op.Write)}, " | ")
				if groups[proof] == nil {
					order = append(order, proof)
				}
				groups[proof] = append(groups[proof], op.Name)
			}
			for _, proof := range order {
				fmt.Fprintf(&out, "| %s | %s | %s |\n", title, strings.Join(groups[proof], "、"), proof)
			}
		}
	}
	return out.Bytes()
}

func save(root string, data catalog, check bool) error {
	generated, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode inventory: %w", err)
	}
	for _, output := range []struct {
		path    string
		content []byte
	}{
		{"docs/platform-matrix.md", markdown(data)},
		{"web/src/generated/platform-evidence.json", append(generated, '\n')},
	} {
		path := filepath.Join(root, output.path)
		if !check {
			if err := os.WriteFile(path, output.content, 0644); err != nil {
				return fmt.Errorf("write generated file: %w", err)
			}
			continue
		}
		current, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read generated file: %w", err)
		}
		if bytes.Equal(current, output.content) {
			continue
		}
		oldLines := strings.Split(string(current), "\n")
		newLines := strings.Split(string(output.content), "\n")
		for i := 0; i < max(len(oldLines), len(newLines)); i++ {
			var before, after string
			if i < len(oldLines) {
				before = oldLines[i]
			}
			if i < len(newLines) {
				after = newLines[i]
			}
			if before != after || i >= min(len(oldLines), len(newLines)) {
				return fmt.Errorf("%s:%d stale; run go run ./cmd/platform-evidence --write\n- %s\n+ %s", path, i+1, before, after)
			}
		}
	}
	return nil
}

func main() {
	write := flag.Bool("write", false, "regenerate the Markdown matrix and web JSON")
	check := flag.Bool("check", false, "verify the catalog baseline and generated files")
	flag.Parse()
	if *write == *check || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	data, err := build("..")
	if err == nil {
		err = save("..", data, *check)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, c := range categories {
		fmt.Printf("%s %d\n", c.name, c.count)
	}
}
