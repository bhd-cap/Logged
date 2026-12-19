package detect

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed rules/*.yml
var builtinFS embed.FS

// SplitDocs splits a multi-document YAML file into individual rule sources.
func SplitDocs(src []byte) ([][]byte, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var out [][]byte
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if node.Kind == 0 || (len(node.Content) > 0 && node.Content[0].Kind == yaml.ScalarNode && node.Content[0].Value == "") {
			continue
		}
		b, err := yaml.Marshal(&node)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// BuiltinSources returns each built-in rule's YAML source keyed by rule id.
func BuiltinSources() (map[string]string, error) {
	out := map[string]string{}
	entries, err := builtinFS.ReadDir("rules")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		b, err := builtinFS.ReadFile("rules/" + e.Name())
		if err != nil {
			return nil, err
		}
		if err := addSources(out, b, e.Name()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DirSources loads *.yml / *.yaml rules from a directory (custom rule packs, Sigma repos).
func DirSources(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !(strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return addSources(out, b, path)
	})
	return out, err
}

func addSources(out map[string]string, b []byte, name string) error {
	docs, err := SplitDocs(b)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for _, d := range docs {
		r, err := Parse(d)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if _, dup := out[r.ID]; dup {
			return fmt.Errorf("%s: duplicate rule id %s", name, r.ID)
		}
		out[r.ID] = string(d)
	}
	return nil
}

// LoadBuiltin compiles all built-in rules.
func LoadBuiltin() ([]*Rule, error) {
	src, err := BuiltinSources()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(src))
	for id := range src {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []*Rule
	for _, id := range ids {
		r, err := Parse([]byte(src[id]))
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
