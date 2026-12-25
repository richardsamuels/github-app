package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/go-github/v88/github"
)

type reviewPR struct {
	Number                          int
	HeadSHA                         string
	Open, Fork, Hidden              bool
	Status, RefreshError, UpdatedAt string
}

type render struct {
	Status, Error, RefreshError string
	Hidden                      bool
	PR                          reviewPR
	Diff                        struct {
		PRNumber            int
		HeadSHA             string
		Summary             *struct{ Removed, Added, Changed *int }
		Failures            []json.RawMessage
		Warnings            []struct{ Level string }
		Withheld, Truncated int
		Resources           []struct{ Parent, Kind, Name, Status string }
	}
}

var incomplete = errors.New("incomplete Konflate render")
var identity = regexp.MustCompile("^[a-zA-Z0-9_./: -]+$")

func (env *render) plan(number int, sha string) (string, string, error) {
	d := env.Diff
	if env.PR.Number != number || !env.PR.Open || env.PR.Fork || env.PR.HeadSHA != sha || env.Hidden || d.PRNumber != number || d.HeadSHA != sha {
		return "", "", stale
	}
	if env.Status != "ready" || env.Error != "" || env.RefreshError != "" || len(d.Failures) > 0 || d.Withheld != 0 || d.Truncated != 0 {
		return "", "", incomplete
	}
	for _, warning := range d.Warnings {
		if warning.Level == "blocking" {
			return "", "", incomplete
		}
	}
	counts := d.Summary
	if counts == nil || counts.Removed == nil || counts.Added == nil || counts.Changed == nil {
		return "", "", incomplete
	}
	var rows []string
	var added, changed int
	for _, item := range d.Resources {
		switch item.Status {
		case "added":
			added++
		case "changed":
			changed++
		case "removed":
			for _, field := range []string{item.Parent, item.Kind, item.Name} {
				if !identity.MatchString(field) {
					return "", "", incomplete
				}
			}
			rows = append(rows, fmt.Sprintf("| `%s` | `%s` | `%s` |", item.Parent, item.Kind, item.Name))
		default:
			return "", "", incomplete
		}
	}
	if len(rows) != *counts.Removed || added != *counts.Added || changed != *counts.Changed {
		return "", "", incomplete
	}
	if len(rows) == 0 {
		return "success", "Konflate found no resource deletions.", nil
	}
	sort.Strings(rows)
	summary := "## Proposed deletions\n\n| Flux owner | Kind | Namespace / name |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n\nApproval records your review of this commit. It does not delete resources."
	if len(summary) > 64000 {
		return "", "", incomplete
	}
	return "action_required", summary, nil
}

var renderClient = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (r *repository) read(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", r.konflate+"/api/"+path, nil)
	if err != nil {
		return err
	}
	resp, err := renderClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return incomplete
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(dst)
}

func (r *repository) plan(ctx context.Context, n int, sha string) (string, string, error) {
	var meta struct{ Repo, Forge string }
	if err := r.read(ctx, "meta", &meta); err != nil {
		return "", "", err
	}
	if meta.Forge != "github" || !strings.EqualFold(meta.Repo, r.owner+"/"+r.name) {
		return "", "", stale
	}
	var env render
	if err := r.read(ctx, fmt.Sprintf("prs/%d/diff", n), &env); err != nil {
		return "", "", err
	}
	return env.plan(n, sha)
}

func (s *server) opened(w http.ResponseWriter, req *http.Request, body []byte) {
	var event github.PullRequestEvent
	if json.Unmarshal(body, &event) != nil {
		w.WriteHeader(400)
		return
	}
	switch event.GetAction() {
	case "opened", "reopened", "synchronize", "ready_for_review":
	default:
		w.WriteHeader(204)
		return
	}
	r := s.repos[event.GetRepo().GetFullName()]
	if r == nil || r.konflate == "" {
		w.WriteHeader(204)
		return
	}
	pr := event.GetPullRequest()
	sha := pr.GetHead().GetSHA()
	if event.GetInstallation().GetID() != r.Installation || event.GetRepo().GetID() != r.ID || pr.GetHead().GetRepo().GetID() != r.ID || pr.GetBase().GetRepo().GetID() != r.ID || event.GetNumber() <= 0 || !validCommitID.MatchString(sha) || github.DeliveryID(req) == "" {
		w.WriteHeader(403)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := s.publish(req.Context(), r, event.GetNumber(), sha, "", "Waiting for the Konflate render."); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}

// Reconcile completed snapshots on startup and after missed deliveries. Only
// changed snapshots consume GitHub API calls. Failed writes get another attempt.
func (s *server) follow(r *repository) {
	seen := map[int]reviewPR{}
	for {
		var prs []reviewPR
		if err := r.read(context.Background(), "prs", &prs); err != nil {
			slog.Warn("Konflate list unavailable", "repository_id", r.ID)
		} else {
			next := map[int]reviewPR{}
			for _, p := range prs {
				if !p.Open || p.Fork || p.Hidden || p.Number <= 0 || !validCommitID.MatchString(p.HeadSHA) {
					continue
				}
				if seen[p.Number] != p {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					err := s.reconcile(ctx, r, p)
					cancel()
					if err != nil {
						slog.Warn("review sync failed", "pr", p.Number, "repository_id", r.ID, "error_type", fmt.Sprintf("%T", err))
						continue
					}
				}
				next[p.Number] = p
			}
			seen = next
		}
		time.Sleep(20 * time.Second)
	}
}

func (s *server) reconcile(ctx context.Context, r *repository, p reviewPR) error {
	result, summary := "", "Waiting for the Konflate render."
	if p.Status == "error" || p.RefreshError != "" {
		result, summary = "failure", "Konflate could not render this revision. Review the Konflate check."
	} else if p.Status == "ready" {
		var err error
		result, summary, err = r.plan(ctx, p.Number, p.HeadSHA)
		if errors.Is(err, incomplete) {
			result, summary = "failure", "Konflate returned an incomplete render. Review the Konflate check."
		} else if err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := s.publish(ctx, r, p.Number, p.HeadSHA, result, summary)
	return err
}
