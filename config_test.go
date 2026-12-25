package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleConfig(t *testing.T) {
	c, err := readConfig("config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if c.AppID != 12345 || c.Check != "Manual approval" || c.Label != "Approve" || c.Repos["owner/repo"].Installation != 67890 {
		t.Fatal("unexpected example configuration")
	}
}

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	data := `app_id=1
private_key_file="/key"
webhook_secret_file="/secret"
[repositories."org/project"]
installation_id=42
token_file="/token"
`
	for _, tc := range []struct {
		name, data string
		valid      bool
	}{
		{"defaults", data, true},
		{"custom", "check_name='Change review'\nbutton_label='Allow'\n" + data, true},
		{"unknown", data + "typo=true", false},
		{"missing token", strings.ReplaceAll(data, "/token", ""), false},
		{"invalid repo", strings.ReplaceAll(data, "org/project", "org/.."), false},
		{"invalid label", "button_label='this is too long for a button'\n" + data, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := readConfig(path)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
			if tc.name == "defaults" && (c.Check != "Manual approval" || c.Label != "Approve") {
				t.Error("missing defaults")
			}
			if tc.name == "custom" && (c.Check != "Change review" || c.Label != "Allow") {
				t.Error("settings ignored")
			}
		})
	}
}

func TestSecretFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	for _, size := range []int{31, 32} {
		value := strings.Repeat("x", size)
		if err := os.WriteFile(path, []byte(value+"\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readSecret(path)
		if size < 32 && err == nil || size >= 32 && (err != nil || got != value) {
			t.Errorf("unexpected result for %d bytes", size)
		}
	}
}
