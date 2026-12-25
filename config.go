package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
		ID           int64  `toml:"repository_id"`
		Installation int64  `toml:"installation_id"`
		Token        string `toml:"token_file"`
		Konflate     string `toml:"konflate_url"`
		PushToken    string `toml:"konflate_push_token_file"`
		SkipUnpruned bool   `toml:"skip_approval_when_pruning_disabled"`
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
	ids := map[int64]bool{}
	for full, entry := range c.Repos {
		_, name, _ := strings.Cut(full, "/")
		if !valid.MatchString(full) || name == "." || name == ".." || entry.ID <= 0 || ids[entry.ID] || entry.Installation <= 0 || entry.Token == "" {
			return config{}, fmt.Errorf("invalid repository configuration for %q", full)
		}
		if entry.SkipUnpruned && entry.Konflate == "" {
			return config{}, errors.New("skip_approval_when_pruning_disabled requires konflate_url")
		}
		if entry.PushToken != "" && entry.Konflate == "" {
			return config{}, errors.New("konflate_push_token_file requires konflate_url")
		}
		if entry.Konflate != "" {
			u, err := url.Parse(entry.Konflate)
			if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
				return config{}, errors.New("invalid konflate_url")
			}
		}
		ids[entry.ID] = true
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
	used := map[string]bool{secret: true}
	s := &server{appID: c.AppID, secret: secret, check: c.Check, label: c.Label, repos: make(map[string]*repository)}
	for full, entry := range c.Repos {
		token, err := readSecret(entry.Token)
		if err != nil {
			return nil, err
		}
		if used[token] {
			return nil, errors.New("each repository token and the webhook secret must be unique")
		}
		used[token] = true
		var push string
		if entry.PushToken != "" {
			push, err = readSecret(entry.PushToken)
			if err != nil {
				return nil, err
			}
			if used[push] {
				return nil, errors.New("use a dedicated Konflate push token")
			}
			used[push] = true
		}
		client, err := installationClient(c, entry.Installation, entry.ID, false)
		if err != nil {
			return nil, err
		}
		protection, err := installationClient(c, entry.Installation, entry.ID, true)
		if err != nil {
			return nil, err
		}
		owner, name, _ := strings.Cut(full, "/")
		s.repos[full] = &repository{
			pushToken: push, konflate: strings.TrimRight(entry.Konflate, "/"), skipUnpruned: entry.SkipUnpruned,
			ID: entry.ID, Installation: entry.Installation, Token: token,
			client: client, protection: protection, owner: owner, name: name,
		}
	}
	return s, nil
}

// Limit Administration read to classic branch protection lookups. Each
// transport caches its own token and refreshes it before expiration.
func tokenScope(id int64, classic bool) *github.InstallationTokenOptions {
	permissions := &github.InstallationPermissions{Metadata: github.Ptr("read")}
	if classic {
		permissions.Administration = github.Ptr("read")
	} else {
		permissions.Checks = github.Ptr("write")
		permissions.PullRequests = github.Ptr("read")
	}
	return &github.InstallationTokenOptions{RepositoryIDs: []int64{id}, Permissions: permissions}
}

func installationClient(c config, installation, id int64, classic bool) (*github.Client, error) {
	apps, err := ghinstallation.NewAppsTransportKeyFromFile(http.DefaultTransport, c.AppID, c.Key)
	if err != nil {
		return nil, errors.New("cannot load GitHub App key")
	}
	tr := ghinstallation.NewFromAppsTransport(apps, installation)
	tr.InstallationTokenOptions = tokenScope(id, classic)
	client := &http.Client{Transport: tr, Timeout: 7 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || len(via) >= 5 {
			return errors.New("unexpected GitHub API redirect")
		}
		return nil
	}}
	return github.NewClient(github.WithHTTPClient(client))
}
