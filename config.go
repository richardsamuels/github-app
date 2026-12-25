package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v88/github"
)

type config struct {
	AppID  int64  `toml:"app_id"`
	Key    string `toml:"private_key_file"`
	Secret string `toml:"webhook_secret_file"`
	Check  string `toml:"check_name"`
	Label  string `toml:"button_label"`
	Repos  map[string]struct {
		Installation int64  `toml:"installation_id"`
		Token        string `toml:"token_file"`
	} `toml:"repositories"`
}

func readConfig(path string) (config, error) {
	c := config{Check: "Manual approval", Label: "Approve"}
	meta, err := toml.DecodeFile(path, &c)
	if err != nil {
		return config{}, errors.New("cannot read or parse TOML configuration")
	}
	if len(meta.Undecoded()) > 0 {
		return config{}, fmt.Errorf("unknown setting %s", meta.Undecoded()[0])
	}
	if c.AppID <= 0 || c.Key == "" || c.Secret == "" || len(c.Repos) == 0 {
		return config{}, errors.New("set app_id, private_key_file, webhook_secret_file and repositories")
	}
	if strings.TrimSpace(c.Check) == "" || strings.TrimSpace(c.Label) == "" || utf8.RuneCountInString(c.Label) > 20 {
		return config{}, errors.New("invalid check_name or button_label")
	}
	valid := regexp.MustCompile(`^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$`)
	for full, entry := range c.Repos {
		_, name, _ := strings.Cut(full, "/")
		if !valid.MatchString(full) || name == "." || name == ".." || entry.Installation <= 0 || entry.Token == "" {
			return config{}, fmt.Errorf("invalid repository configuration for %q", full)
		}
	}
	return c, nil
}

func readSecret(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(string(data), "\r\n")
	if len(value) < 32 {
		return "", fmt.Errorf("secret in %s must contain at least 32 bytes", path)
	}
	return value, nil
}

func newServer(c config) (*server, error) {
	secret, err := readSecret(c.Secret)
	if err != nil {
		return nil, err
	}
	apps, err := ghinstallation.NewAppsTransportKeyFromFile(http.DefaultTransport, c.AppID, c.Key)
	if err != nil {
		return nil, errors.New("cannot load GitHub App key")
	}
	s := &server{appID: c.AppID, secret: secret, check: c.Check, label: c.Label, repos: make(map[string]*repository)}
	for full, entry := range c.Repos {
		token, err := readSecret(entry.Token)
		if err != nil {
			return nil, err
		}
		tr := ghinstallation.NewFromAppsTransport(apps, entry.Installation)
		client, err := github.NewClient(github.WithHTTPClient(&http.Client{Transport: tr, Timeout: 7 * time.Second}))
		if err != nil {
			return nil, err
		}
		owner, name, _ := strings.Cut(full, "/")
		s.repos[full] = &repository{Installation: entry.Installation, Token: token, client: client, owner: owner, name: name}
	}
	return s, nil
}
