package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v88/github"
)

var (
	validCommitID = regexp.MustCompile("^([0-9a-f]{40}|[0-9a-f]{64})$")
	stale         = errors.New("check or pull request has changed")
	denied        = errors.New("write access required")
)

func failure(w http.ResponseWriter, err error) {
	var primary *github.RateLimitError
	var secondary *github.AbuseRateLimitError
	var delay time.Duration
	switch {
	case errors.As(err, &primary):
		delay = time.Until(primary.Rate.Reset.Time)
	case errors.As(err, &secondary):
		delay = secondary.GetRetryAfter()
	default:
		writeFailure(w, err)
		return
	}
	if delay <= 0 {
		delay = time.Minute
	}
	seconds := int((delay + time.Second - 1) / time.Second)
	slog.Warn("GitHub rate limit", "retry_after_seconds", seconds)
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	http.Error(w, "GitHub rate limit", http.StatusTooManyRequests)
}

func writeFailure(w http.ResponseWriter, err error) {
	switch err {
	case stale:
		http.Error(w, err.Error(), 409)
	case denied, independentReview:
		http.Error(w, err.Error(), 403)
	default:
		slog.Error("GitHub request failed", "error_type", fmt.Sprintf("%T", err))
		http.Error(w, "GitHub request failed", 502)
	}
}

func (r *repository) base(ctx context.Context, pr int, sha string, approver int64) (string, error) {
	p, _, err := r.client.PullRequests.Get(ctx, r.owner, r.name, pr)
	if err != nil {
		return "", err
	}
	if p.GetBase().GetRepo().GetID() != r.ID || p.GetHead().GetRepo().GetID() != r.ID {
		return "", stale
	}
	if p.GetState() != "open" || p.GetHead().GetSHA() != sha || !strings.EqualFold(p.GetHead().GetRepo().GetFullName(), r.owner+"/"+r.name) || !validCommitID.MatchString(p.GetBase().GetSHA()) {
		return "", stale
	}
	if approver != 0 {
		if p.GetUser().GetID() <= 0 {
			return "", stale
		}
		if approver == p.GetUser().GetID() {
			if err := r.selfApproval(ctx, p.GetBase().GetRef()); err != nil {
				return "", err
			}
		}
	}
	return p.GetBase().GetSHA(), nil
}

func (s *server) current(ctx context.Context, r *repository, sha string) (*github.CheckRun, error) {
	result, _, err := r.client.Checks.ListCheckRunsForRef(ctx, r.owner, r.name, sha, &github.ListCheckRunsOptions{
		AppID: &s.appID, CheckName: &s.check, Filter: github.Ptr("all"),
	})
	if err != nil {
		return nil, err
	}
	if result.GetTotal() != len(result.CheckRuns) || len(result.CheckRuns) > 1 {
		return nil, stale
	}
	if len(result.CheckRuns) == 0 {
		return nil, nil
	}
	run := result.CheckRuns[0]
	if run.GetApp().GetID() != s.appID || run.GetName() != s.check || run.GetHeadSHA() != sha || run.GetID() <= 0 {
		return nil, stale
	}
	return run, nil
}

// GitHub stores the review context in external_id. A new nonce prevents
// replay even if an earlier version of the summary is restored.
func revision(pr int, base, summary string) string {
	summaryDigest := sha256.Sum256([]byte(summary))
	return fmt.Sprintf("v1:%d:%s:%x:", pr, base, summaryDigest)
}

func (s *server) publish(ctx context.Context, r *repository, pr int, sha, result, summary string) (*github.CheckRun, error) {
	base, err := r.base(ctx, pr, sha, 0)
	if err != nil {
		return nil, err
	}
	run, err := s.current(ctx, r, sha)
	if err != nil {
		return nil, err
	}
	prefix := revision(pr, base, summary)
	if run != nil {
		if !strings.HasPrefix(run.GetExternalID(), fmt.Sprintf("v1:%d:", pr)) {
			return nil, stale
		}
		// A delayed PR webhook must never reset an existing decision.
		if result == "" || (strings.HasPrefix(run.GetExternalID(), prefix) && (run.GetConclusion() == result || (result == "action_required" && run.GetConclusion() == "success"))) {
			return run, nil
		}
	}
	nonce := rand.Text()[:20]
	title := fmt.Sprintf("Review requested for PR #%d", pr)
	body := github.CreateCheckRunOptions{Name: s.check, HeadSHA: sha, ExternalID: github.Ptr(prefix + nonce), Status: github.Ptr("completed"),
		Output: &github.CheckRunOutput{Title: &title, Summary: &summary}}
	if result != "" {
		body.Conclusion = &result
	}
	switch result {
	case "":
		body.Status = github.Ptr("in_progress")
		title = "Waiting for Konflate"
	case "failure":
		title = "Review unavailable"
	case "success":
		title = "No manual approval needed"
		if strings.HasPrefix(summary, unmanagedHeading) {
			title = "Pruning disabled · resources retained and unmanaged"
		}
	case "action_required":
		body.Actions = []*github.CheckRunAction{{Label: s.label, Description: "Approve this revision", Identifier: nonce}}
	default:
		return nil, stale
	}
	if run != nil {
		if body.Actions == nil {
			body.Actions = []*github.CheckRunAction{}
		}
		return r.update(ctx, run.GetID(), map[string]any{"external_id": body.ExternalID, "status": body.Status, "conclusion": body.Conclusion, "output": body.Output, "actions": body.Actions})
	}
	created, _, err := r.client.Checks.CreateCheckRun(ctx, r.owner, r.name, body)
	return created, err
}

func (s *server) approve(ctx context.Context, r *repository, e *github.CheckRunEvent) error {
	clicked := e.GetCheckRun()
	sha := clicked.GetHeadSHA()
	if !validCommitID.MatchString(sha) || clicked.GetID() <= 0 {
		return stale
	}
	run, err := s.current(ctx, r, sha)
	if err != nil {
		return err
	}
	if run.GetID() != clicked.GetID() || run.GetExternalID() != clicked.GetExternalID() || run.GetConclusion() != "action_required" {
		return stale
	}
	parts := strings.Split(run.GetExternalID(), ":")
	nonce := e.GetRequestedAction().GetIdentifier()
	if len(parts) != 5 || len(nonce) != 20 || parts[4] != nonce {
		return stale
	}
	pr, err := strconv.Atoi(parts[1])
	if err != nil || pr <= 0 {
		return stale
	}
	login := e.GetSender().GetLogin()
	perm, _, err := r.client.Repositories.GetPermissionLevel(ctx, r.owner, r.name, login)
	if err != nil {
		return err
	}
	if perm.GetUser().GetID() != e.GetSender().GetID() || (perm.GetPermission() != "write" && perm.GetPermission() != "admin") {
		return denied
	}
	base, err := r.base(ctx, pr, sha, e.GetSender().GetID())
	if err != nil {
		return err
	}
	summary := run.GetOutput().GetSummary()
	if revision(pr, base, summary)+nonce != run.GetExternalID() {
		return stale
	}

	if r.konflate != "" {
		state, current, err := r.plan(ctx, pr, sha)
		if err != nil {
			return err
		}
		if state != "action_required" || current != summary {
			return stale
		}
	}

	// go-github omits empty actions. Send the empty array to remove the button.
	body := map[string]any{"status": "completed", "conclusion": "success", "actions": []any{},
		"output": map[string]string{"title": "Approved by @" + login, "summary": summary}}
	_, err = r.update(ctx, run.GetID(), body)
	return err
}

func (r *repository) update(ctx context.Context, id int64, body map[string]any) (*github.CheckRun, error) {
	path := fmt.Sprintf("repos/%s/%s/check-runs/%d", r.owner, r.name, id)
	req, err := r.client.NewRequest(ctx, "PATCH", path, body)
	if err != nil {
		return nil, err
	}
	var updated github.CheckRun
	_, err = r.client.Do(req, &updated)
	return &updated, err
}
