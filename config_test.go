package main

import (
	"encoding/json"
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
repository_id=101
installation_id=42
token_file="/token"
`
	ci := `[ci]
paperclip_url="https://paperclip/api/routine-triggers/public/test/fire"
secret_file="/ci"
`
	for _, tc := range []struct {
		name, data string
		valid      bool
	}{
		{"defaults", data, true},
		{"skip unpruned", data + "konflate_url='http://konflate:8080'\nskip_approval_when_pruning_disabled=true\n", true},
		{"skip without URL", data + "skip_approval_when_pruning_disabled=true\n", false},
		{"skip wrong type", data + "konflate_url='http://konflate:8080'\nskip_approval_when_pruning_disabled='true'\n", false},
		{"separate CI", data + ci, true},
		{"CI only", strings.Split(data, "[repositories.")[0] + ci, true},
		{"no features", strings.Split(data, "[repositories.")[0], false},
		{"unexpected CI list", data + ci + `[ci.repositories."org/other"]
repository_id=102`, false},
		{"credentials in URL", data + strings.Replace(ci, "//paperclip", "//secret@paperclip", 1), false},
		{"missing secret", data + strings.Replace(ci, `secret_file="/ci"`, "", 1), false},
		{"refresh", data + "konflate_url='http://konflate:8080'\nkonflate_push_token_file='/push'\n", true},
		{"refresh without url", data + "konflate_push_token_file='/push'\n", false},
		{"custom", "check_name='Change review'\nbutton_label='Allow'\n" + data, true},
		{"unknown", data + "typo=true", false},
		{"missing ID", strings.ReplaceAll(data, "repository_id=101", ""), false},
		{"duplicate ID", data + `[repositories."org/other"]
repository_id=101
installation_id=42
token_file="/another"
`, false},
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
			if tc.valid && c.Repos["org/project"].SkipUnpruned != (tc.name == "skip unpruned") {
				t.Fatal("unexpected approval policy")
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

func TestInstallationTokenScope(t *testing.T) {
	for _, tc := range []struct {
		classic bool
		want    string
	}{
		{false, `{"repository_ids":[101],"permissions":{"checks":"write","metadata":"read","pull_requests":"read"}}`},
		{true, `{"repository_ids":[101],"permissions":{"administration":"read","metadata":"read"}}`},
	} {
		got, err := json.Marshal(tokenScope(101, tc.classic))
		if err != nil || string(got) != tc.want {
			t.Errorf("unexpected token scope %s: %v", got, err)
		}
	}
}

func TestSharedSecretRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := readConfig("config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	c.Secret = path
	entry := c.Repos["owner/repo"]
	entry.Token = path
	c.Repos["owner/repo"] = entry
	if _, err := newServer(c); err == nil || !strings.Contains(err.Error(), "unique") {
		t.Fatal("reused secret must fail startup")
	}
}
