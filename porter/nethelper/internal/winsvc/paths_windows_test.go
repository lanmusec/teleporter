//go:build windows

package winsvc

import (
	"strings"
	"testing"
)

func TestNormalizeRootRejectsDriveRoot(t *testing.T) {
	if _, err := NormalizeRoot(`C:\`); err == nil {
		t.Fatal("accepted a filesystem root")
	}
	root, err := NormalizeRoot(t.TempDir())
	if err != nil || root == "" {
		t.Fatalf("root = %q, %v", root, err)
	}
}

func TestValidateServiceName(t *testing.T) {
	for _, name := range []string{"tporter-net-helper", "tporter-smoke-1234", "a.b_c"} {
		if err := ValidateServiceName(name); err != nil {
			t.Fatalf("%q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "has space", `bad"quote`, `bad\slash`} {
		if err := ValidateServiceName(name); err == nil {
			t.Fatalf("%q accepted", name)
		}
	}
}

func TestImagePathQuotesSpaces(t *testing.T) {
	root := `C:\ProgramData\tporter test\net-helper`
	image := ImagePath(root, "tporter-net-helper")
	for _, want := range []string{
		`"C:\ProgramData\tporter test\net-helper\bin\tporter-net-helper.exe"`,
		"service",
		"--root",
		`"C:\ProgramData\tporter test\net-helper"`,
		"--service-name",
	} {
		if !strings.Contains(image, want) {
			t.Fatalf("image path %q missing %q", image, want)
		}
	}
}
