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
		Warnings            []struct{ Level, Rule, Resource, Detail string }
		Withheld, Truncated int
		Resources           []diffResource
	}
}

var incomplete = errors.New("incomplete Konflate render")
var identity = regexp.MustCompile("^[a-zA-Z0-9_./: -]+$")

// Konflate 0.7.3 identifies the withheld side only in the warning text.
// Accept direct output from one resumed parent per warning. A new format
// or a withheld subtree needs review of the upstream contract first.
var suspendedBase = regexp.MustCompile("^suspended on base; its (1 rendered resource is|([2-9]|[1-9][0-9]+) rendered resources are) left out of the diff$")

func (env *render) resumedParents() ([]string, error) {
	d := env.Diff
	resumed := make(map[string]int)
	withheld := make(map[string]string)
	for _, w := range d.Warnings {
		if w.Level == "blocking" {
			return nil, incomplete
		}
		if d.Withheld == 0 {
			continue
		}
		switch w.Rule {
		case "resumes":
			if w.Level != "caution" {
				return nil, incomplete
			}
			resumed[w.Resource]++
		case "diff-withheld":
			if w.Level != "caution" || !suspendedBase.MatchString(w.Detail) || withheld[w.Resource] != "" {
				return nil, incomplete
			}
			withheld[w.Resource] = w.Detail
		}
	}
	if len(withheld) != d.Withheld {
		return nil, incomplete
	}
	if len(withheld) == 0 {
		return nil, nil
	}
	var rows []string
	for _, item := range d.Resources {
		label := item.Kind + " " + item.Name
		detail, ok := withheld[label]
		if !ok {
			continue
		}
		if (item.Kind != "Kustomization" && item.Kind != "HelmRelease") ||
			item.Status != "changed" || resumed[label] != 1 || !identity.MatchString(item.Name) {
			return nil, incomplete
		}
		delete(resumed, label)
		rows = append(rows, fmt.Sprintf("- `%s` — %s", label, detail))
	}
	if len(rows) != d.Withheld {
		return nil, incomplete
	}
	sort.Strings(rows)
	return rows, nil
}

var kustomizationLabel = regexp.MustCompile(`^Kustomization [a-z0-9][-a-z0-9]*/[a-z0-9][-a-z0-9.]*$`)

const unmanagedHeading = "## Retained resources"

// Konflate 0.7.3 aggregates non-pruned removals by owner. Only the warning
// detail carries a count. Require exact coverage and fall back to manual
// review when the format changes or evidence is missing or contradictory.
func (env *render) allUnpruned() bool {
	counts := map[string]int{}
	for _, item := range env.Diff.Resources {
		if item.Status == "removed" {
			if !kustomizationLabel.MatchString(item.Parent) {
				return false
			}
			counts[item.Parent]++
		}
	}
	if len(counts) == 0 {
		return false
	}
	for _, w := range env.Diff.Warnings {
		if strings.Contains(w.Detail, "(the Kustomization prunes:") {
			return false
		}
		switch w.Rule {
		case "resumes", "diff-withheld":
			return false
		case "not-pruned":
			count := counts[w.Resource]
			if w.Level != "caution" || count == 0 {
				return false
			}
			noun, pronoun := "resources", "them"
			if count == 1 {
				noun, pronoun = "resource", "it"
			}
			expected := fmt.Sprintf("%d removed %s under %s, which does not prune; Flux will leave %s running in-cluster, unmanaged", count, noun, w.Resource, pronoun)
			if w.Detail != expected {
				return false
			}
			delete(counts, w.Resource)
		}
	}
	return len(counts) == 0
}

func (env *render) plan(number int, sha string, skipUnpruned bool) (string, string, error) {
	d := env.Diff
	if env.PR.Number != number || !env.PR.Open || env.PR.Fork || env.PR.HeadSHA != sha || env.Hidden || d.PRNumber != number || d.HeadSHA != sha {
		return "", "", stale
	}
	if env.Status != "ready" || env.Error != "" || env.RefreshError != "" || len(d.Failures) > 0 || d.Truncated != 0 {
		return "", "", incomplete
	}
	resumes, err := env.resumedParents()
	if err != nil {
		return "", "", err
	}
	counts := d.Summary
	if counts == nil || counts.Removed == nil || counts.Added == nil || counts.Changed == nil {
		return "", "", incomplete
	}
	var rows, replacements []string
	var added, changed int
	rotations := configMapRotations(d.Resources)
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
			if next := rotations[resourceID{item.Parent, item.Kind, item.Name}]; next != "" {
				replacements = append(replacements, fmt.Sprintf("- `%s` · `%s` → `%s`", item.Parent, item.Name, next))
			} else {
				rows = append(rows, fmt.Sprintf("| `%s` | `%s` | `%s` |", item.Parent, item.Kind, item.Name))
			}
		default:
			return "", "", incomplete
		}
	}
	if len(rows)+len(replacements) != *counts.Removed || added != *counts.Added || changed != *counts.Changed {
		return "", "", incomplete
	}
	if len(rows) == 0 && len(resumes) == 0 && len(replacements) == 0 {
		return "success", "Konflate found no resource deletions.", nil
	}
	retained := len(rows) > 0 && skipUnpruned && len(resumes) == 0 && env.allUnpruned()
	heading := "## Proposed deletions"
	if retained {
		heading = unmanagedHeading
	}
	var summary string
	if len(resumes) > 0 {
		summary = "## Resuming reconciliation\n\nKonflate could not compare these resources against the suspended base. Review accumulated changes before approving.\n\n" + strings.Join(resumes, "\n") + "\n\n"
	}
	if len(rows) > 0 {
		sort.Strings(rows)
		summary += heading + "\n\n| Flux owner | Kind | Namespace / name |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n\n"
	}
	if retained {
		summary += "Konflate reports pruning disabled for every owner above. Flux will leave these resources running and unmanaged.\n\n"
	}
	if len(replacements) > 0 {
		sort.Strings(replacements)
		summary += "## Generated ConfigMap replacements (no approval needed)\n\n" + strings.Join(replacements, "\n") + "\n\n"
	}
	result := "success"
	if len(resumes) > 0 || (len(rows) > 0 && !retained) {
		result = "action_required"
		summary += "Approval records your review of this commit. It does not delete resources."
	}
	if len(summary) > 64000 {
		return "", "", incomplete
	}
	return result, summary, nil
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

func (r *repository) verifySource(ctx context.Context) error {
	var meta struct{ Repo, Forge string }
	if err := r.read(ctx, "meta", &meta); err != nil {
		return err
	}
	if meta.Forge != "github" || !strings.EqualFold(meta.Repo, r.owner+"/"+r.name) {
		return stale
	}
	return nil
}

func (r *repository) plan(ctx context.Context, n int, sha string) (string, string, error) {
	if err := r.verifySource(ctx); err != nil {
		return "", "", err
	}
	var env render
	if err := r.read(ctx, fmt.Sprintf("prs/%d/diff", n), &env); err != nil {
		return "", "", err
	}
	return env.plan(n, sha, r.skipUnpruned)
}

func (s *server) opened(w http.ResponseWriter, req *http.Request, body []byte, relayStatus int) {
	var event github.PullRequestEvent
	if json.Unmarshal(body, &event) != nil {
		w.WriteHeader(400)
		return
	}
	switch event.GetAction() {
	case "opened", "reopened", "synchronize", "ready_for_review":
	default:
		w.WriteHeader(relayStatus)
		return
	}
	r := s.repos[event.GetRepo().GetFullName()]
	if r == nil || r.konflate == "" {
		w.WriteHeader(relayStatus)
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
	w.WriteHeader(relayStatus)
}

// Reconcile completed snapshots on startup and after missed deliveries. Only
// changed snapshots consume GitHub API calls. Failed writes get another attempt.
func (s *server) follow(r *repository) {
	seen := map[int]reviewPR{}
	var startup startupRefresh
	for {
		var prs []reviewPR
		if err := r.read(context.Background(), "prs", &prs); err != nil {
			slog.Warn("Konflate list unavailable", "repository_id", r.ID)
		} else if err := startup.queue(context.Background(), r, prs); err != nil {
			slog.Warn("Konflate startup refresh unavailable", "repository_id", r.ID, "error_type", fmt.Sprintf("%T", err))
		} else {
			next := map[int]reviewPR{}
			for _, p := range prs {
				if !p.eligible() {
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
