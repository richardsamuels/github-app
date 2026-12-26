package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v88/github"
)

const actionsID = 15368 // GitHub.com /apps/github-actions

type ciRelay struct {
	config *ciConfig
	secret string
	app    *github.Client
	client func(int64, int64) (*github.Client, error)
}

// Omit user-controlled text, including PR titles, head branch names and logs.
type ciMessage struct {
	Event        string    `json:"event_type"`
	Repository   string    `json:"repository"`
	RepositoryID int64     `json:"repository_id"`
	Branch       string    `json:"base_branch"`
	Pull         int       `json:"pull_request,omitempty"`
	SHA          string    `json:"head_sha"`
	Conclusion   string    `json:"conclusion"`
	Updated      time.Time `json:"updated_at"`
}

func (c *ciRelay) handle(ctx context.Context, payload []byte) int {
	var event github.CheckSuiteEvent
	if json.Unmarshal(payload, &event) != nil {
		return http.StatusBadRequest
	}
	suite := event.GetCheckSuite()
	full := event.GetRepo().GetFullName()
	installation, id := event.GetInstallation().GetID(), event.GetRepo().GetID()
	if event.GetAction() != "completed" || suite.GetStatus() != "completed" || suite.GetApp().GetID() != actionsID {
		return http.StatusNoContent
	}
	if !validRepository(full) || id <= 0 || installation <= 0 {
		return http.StatusForbidden
	}
	if !validCommitID.MatchString(suite.GetHeadSHA()) || suite.GetID() <= 0 || suite.GetHeadBranch() == "" {
		return http.StatusBadRequest
	}
	msg, err := c.snapshot(ctx, installation, id, full, suite)
	if err == nil && msg != nil {
		err = c.send(ctx, *msg)
	}
	if err != nil {
		slog.Warn("CI delivery failed", "repository_id", id, "suite_id", suite.GetID(), "error_type", fmt.Sprintf("%T", err))
		return http.StatusServiceUnavailable
	}
	return http.StatusNoContent
}

// A suite webhook tells us when to look. Read the current branch so a late
// delivery cannot announce an old SHA or an earlier attempt's conclusion.
func (c *ciRelay) snapshot(ctx context.Context, installation, id int64, full string, event *github.CheckSuite) (*ciMessage, error) {
	owner, name, _ := strings.Cut(full, "/")
	client, err := c.client(installation, id)
	if err != nil {
		return nil, err
	}
	repo, resp, err := client.Repositories.Get(ctx, owner, name)
	if resp != nil && resp.StatusCode == 404 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if repo.GetID() != id || repo.GetFullName() != full || repo.GetDefaultBranch() == "" {
		return nil, nil
	}
	branch, sha := event.GetHeadBranch(), event.GetHeadSHA()
	msg := ciMessage{Event: "github_ci", Repository: full, RepositoryID: id, Branch: repo.GetDefaultBranch(), SHA: sha}
	if branch != msg.Branch {
		// GitHub can omit pull_requests even for open same-repository heads.
		pulls, _, err := client.PullRequests.List(ctx, owner, name, &github.PullRequestListOptions{
			State: "open", Head: owner + ":" + branch, Base: msg.Branch,
		})
		if err != nil {
			return nil, err
		}
		for _, pr := range pulls {
			head, base := pr.GetHead(), pr.GetBase()
			if pr.GetState() == "open" && head.GetRepo().GetID() == id && base.GetRepo().GetID() == id &&
				head.GetSHA() == sha && head.GetRef() == branch && base.GetRef() == msg.Branch {
				if msg.Pull != 0 {
					return nil, errors.New("ambiguous CI head")
				}
				msg.Pull = pr.GetNumber()
			}
		}
		if msg.Pull <= 0 {
			return nil, nil
		}
	}
	suites, resp, err := client.Checks.ListCheckSuitesForRef(ctx, owner, name, "refs/heads/"+branch,
		&github.ListCheckSuiteOptions{AppID: github.Ptr(int64(actionsID)), ListOptions: github.ListOptions{PerPage: 100}})
	if resp != nil && resp.StatusCode == 404 {
		return nil, nil
	} // Deleted branch.
	if err != nil {
		return nil, err
	}
	if suites == nil || resp.NextPage != 0 || suites.GetTotal() != len(suites.CheckSuites) {
		return nil, errors.New("incomplete CI snapshot")
	}
	found := false
	for _, suite := range suites.CheckSuites {
		if suite.GetApp().GetID() != actionsID || suite.GetHeadBranch() != branch || suite.GetHeadSHA() != sha {
			continue
		}
		if suite.GetID() == event.GetID() {
			if suite.GetStatus() != "completed" {
				return nil, errors.New("suite not yet complete")
			}
			found = true
		}
		if suite.GetStatus() != "completed" {
			return nil, nil
		}
		switch suite.GetConclusion() {
		case "failure", "timed_out", "action_required", "startup_failure", "stale":
			msg.Conclusion = "failure"
		case "cancelled":
			if msg.Conclusion != "failure" {
				msg.Conclusion = "cancelled"
			}
		case "success":
			if msg.Conclusion == "" {
				msg.Conclusion = "success"
			}
		case "skipped", "neutral":
		default:
			return nil, errors.New("unknown CI conclusion")
		}
		if updated := suite.GetUpdatedAt().Time; updated.After(msg.Updated) {
			msg.Updated = updated.UTC()
		}
	}
	if !found || msg.Conclusion == "" {
		return nil, nil
	}
	if msg.Updated.IsZero() {
		return nil, errors.New("missing suite timestamp")
	}
	return &msg, nil
}

var hermesHTTP = &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (c *ciRelay) send(ctx context.Context, msg ciMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.URL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	// Standard Webhooks signs the identity too. Hermes deduplicates the same
	// snapshot across separate suite events and newly timestamped retries.
	id := fmt.Sprintf("ci-%x", sha256.Sum256(data))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(c.secret))
	io.WriteString(mac, id+"."+ts+".")
	mac.Write(data)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Webhook-Id", id)
	req.Header.Set("Webhook-Timestamp", ts)
	req.Header.Set("Webhook-Signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	res, err := hermesHTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var result struct {
		Status     string
		Reason     string
		Route      string
		DeliveryID string `json:"delivery_id"`
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(body) > 4096 || json.Unmarshal(body, &result) != nil {
		return errors.New("invalid Hermes response")
	}
	admitted := result.DeliveryID == id && (res.StatusCode == 202 && result.Status == "accepted" || res.StatusCode == 200 && result.Status == "duplicate")
	suppressed := res.StatusCode == 200 && result.Status == "ignored" && result.Reason == "script" && result.Route == path.Base(req.URL.Path) && result.DeliveryID == ""
	if !admitted && !suppressed {
		return errors.New("unexpected Hermes acknowledgement")
	}
	slog.Info("CI notification", "repository_id", msg.RepositoryID, "pr", msg.Pull, "sha", msg.SHA, "conclusion", msg.Conclusion, "delivery", id, "status", result.Status)
	return nil
}
