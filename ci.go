package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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

// Send only repository and CI metadata. Treat branch names as untrusted data.
type ciMessage struct {
	// Pull and Review identify GitHub objects, never Paperclip tasks.
	Pull          int       `json:"pull_request,omitempty"`
	Review        int64     `json:"review_id,omitempty"`
	Event         string    `json:"event_type"`
	Repository    string    `json:"repository"`
	RepositoryID  int64     `json:"repository_id"`
	Branch        string    `json:"branch"`
	DefaultBranch string    `json:"default_branch"`
	SHA           string    `json:"head_sha"`
	Conclusion    string    `json:"conclusion"`
	Updated       time.Time `json:"updated_at"`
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
	msg := ciMessage{Event: "github_ci", Repository: full, RepositoryID: id, Branch: branch, DefaultBranch: repo.GetDefaultBranch(), SHA: sha}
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
	// A branch push and a pull request can share a commit. The suite's
	// pull_requests field alone cannot distinguish those workflow triggers.
	runs, resp, err := client.Actions.ListRepositoryWorkflowRuns(ctx, owner, name, &github.ListWorkflowRunsOptions{
		HeadSHA: sha, Branch: branch, ListOptions: github.ListOptions{PerPage: 100},
	})
	if err != nil {
		return nil, err
	}
	if runs == nil || resp.NextPage != 0 || runs.GetTotalCount() != len(runs.WorkflowRuns) {
		return nil, errors.New("incomplete workflow snapshot")
	}
	triggers := make(map[int64]string)
	for _, run := range runs.WorkflowRuns {
		if run.GetHeadSHA() == sha && run.GetHeadBranch() == branch {
			trigger := run.GetEvent()
			if trigger == "pull_request" && (!c.config.Plugin || run.GetHeadRepository().GetID() != id) {
				trigger = "ignored"
			}
			triggers[run.GetCheckSuiteID()] = trigger
		}
	}
	found := false
	for _, suite := range suites.CheckSuites {
		if suite.GetApp().GetID() != actionsID || suite.GetHeadBranch() != branch || suite.GetHeadSHA() != sha {
			continue
		}
		switch triggers[suite.GetID()] {
		case "push", "schedule", "workflow_dispatch", "pull_request":
		case "":
			return nil, errors.New("workflow trigger unavailable")
		default:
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
	if !found || msg.Conclusion == "" || (!c.config.Plugin && branch != msg.DefaultBranch && msg.Conclusion != "failure") {
		return nil, nil
	}
	if msg.Updated.IsZero() {
		return nil, errors.New("missing suite timestamp")
	}
	return &msg, nil
}

var paperclipHTTP = &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (c *ciRelay) send(ctx context.Context, msg ciMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.URL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	// Suite events and redeliveries for the same snapshot share a routine run.
	id := fmt.Sprintf("ci-%x", sha256.Sum256(data))
	mac := hmac.New(sha256.New, []byte(c.secret))
	if c.config.Plugin {
		stamp := fmt.Sprint(time.Now().Unix())
		req.Header.Set("X-Aselia-Timestamp", stamp)
		mac.Write([]byte(stamp + "."))
	}
	mac.Write(data)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", id)
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	res, err := paperclipHTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if c.config.Plugin {
		var receipt struct {
			Status     string
			DeliveryID string
		}
		if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&receipt) != nil || receipt.Status != "success" || receipt.DeliveryID == "" {
			return errors.New("unexpected plugin acknowledgement")
		}
		slog.Info("Paperclip plugin delivery", "event", msg.Event, "repository_id", msg.RepositoryID, "delivery", id)
		return nil
	}
	var result struct {
		Status string `json:"status"`
		Key    string `json:"idempotencyKey"`
		Test   bool   `json:"test"`
	}
	if res.StatusCode != http.StatusAccepted || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&result) != nil {
		return errors.New("unexpected Paperclip routine acknowledgement")
	}
	// During setup Paperclip records only a test receipt. Replaying that
	// delivery after activation will not start work.
	if result.Status == "test_received" && result.Test {
		slog.Info("Paperclip recorded CI setup test", "repository_id", msg.RepositoryID)
		return nil
	}
	if result.Key != id {
		return errors.New("Paperclip delivery key mismatch")
	}
	switch result.Status {
	case "received", "coalesced", "issue_created", "completed":
	default:
		return errors.New("Paperclip routine did not accept CI")
	}
	slog.Info("CI notification", "repository_id", msg.RepositoryID, "sha", msg.SHA, "conclusion", msg.Conclusion, "delivery", id, "status", result.Status)
	return nil
}

// Forward only metadata from signed, same-repository events. A fork can use
// the same branch name as a local worktree without owning that worktree.
func (c *ciRelay) pullEvent(ctx context.Context, kind string, body []byte) int {
	var event struct {
		Action       string                    `json:"action"`
		Repo         *github.Repository        `json:"repository"`
		Installation *github.Installation      `json:"installation"`
		PR           *github.PullRequest       `json:"pull_request"`
		Review       *github.PullRequestReview `json:"review"`
	}
	if json.Unmarshal(body, &event) != nil {
		return http.StatusBadRequest
	}
	pr, repo := event.PR, event.Repo
	head := pr.GetHead()
	if repo.GetID() <= 0 || event.Installation.GetID() <= 0 || head.GetRepo().GetID() != repo.GetID() || pr.GetBase().GetRepo().GetID() != repo.GetID() || !validRepository(repo.GetFullName()) || pr.GetNumber() <= 0 || head.GetRef() == "" || !validCommitID.MatchString(head.GetSHA()) {
		return http.StatusNoContent
	}
	msg := ciMessage{Event: "github_pr", Repository: repo.GetFullName(), RepositoryID: repo.GetID(), Branch: head.GetRef(), DefaultBranch: repo.GetDefaultBranch(), SHA: head.GetSHA(), Pull: pr.GetNumber(), Updated: pr.GetUpdatedAt().Time, Conclusion: event.Action}
	if kind == "pull_request_review" {
		msg.Review = event.Review.GetID()
		if msg.Review <= 0 || (event.Action != "submitted" && event.Action != "dismissed") {
			return http.StatusNoContent
		}
		msg.Conclusion = "review_" + strings.ToLower(event.Review.GetState())
		switch msg.Conclusion {
		case "review_approved", "review_changes_requested", "review_commented", "review_dismissed":
		default:
			return http.StatusNoContent
		}
	} else {
		switch event.Action {
		case "opened", "reopened", "synchronize", "ready_for_review":
		case "closed":
			if pr.GetMerged() {
				msg.Conclusion = "merged"
			}
		default:
			return http.StatusNoContent
		}
	}
	if err := c.send(ctx, msg); err != nil {
		slog.Warn("PR delivery failed", "repository_id", repo.GetID(), "pr", pr.GetNumber())
		return http.StatusServiceUnavailable
	}
	return http.StatusNoContent
}
