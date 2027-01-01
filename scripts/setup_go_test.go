package scripts

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestSetupGoModulePin(t *testing.T) {
	mod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)[ \t]*(?://.*)?\r?$`).FindStringSubmatch(string(mod))
	if pin == nil {
		t.Fatal("go.mod must specify an exact Go patch version for actions/setup-go")
	}
	// setup-go can prefer a toolchain directive over the go directive.
	toolchain := regexp.MustCompile(`(?m)^toolchain[ \t]+go(\S+)`).FindStringSubmatch(string(mod))
	if toolchain != nil && toolchain[1] != pin[1] {
		t.Errorf("go.mod toolchain go%s overrides the Go pin %s", toolchain[1], pin[1])
	}
}

// An explicit go-version takes precedence even when go-version-file is set.
func usesGoMod(inputs map[string]any) bool {
	for name := range inputs {
		if strings.EqualFold(name, "go-version") {
			return false
		}
	}
	return inputs["go-version-file"] == "go.mod"
}

func TestSetupGoRejectsOverrides(t *testing.T) {
	for _, version := range []string{"1.27.x", "1.27.4"} {
		if usesGoMod(map[string]any{"go-version-file": "go.mod", "go-version": version}) {
			t.Errorf("accepted go-version override %q", version)
		}
	}
}

func TestSetupGoUsesGoMod(t *testing.T) {
	const dir = "../.github/workflows"
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, file := range files {
		ext := filepath.Ext(file.Name())
		if file.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct {
			Jobs map[string]struct {
				Steps []struct {
					Uses string
					With map[string]any
				}
			}
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatalf("%s: %v", file.Name(), err)
		}
		for job, config := range workflow.Jobs {
			for i, step := range config.Steps {
				action, _, _ := strings.Cut(step.Uses, "@")
				if !strings.EqualFold(action, "actions/setup-go") {
					continue
				}
				checked++
				if !usesGoMod(step.With) {
					t.Errorf("%s job %s step %d: use go-version-file: go.mod without go-version", file.Name(), job, i+1)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no actions/setup-go steps found")
	}
}
