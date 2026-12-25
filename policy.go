package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/google/go-github/v88/github"
)

type reviews struct {
	Count             *int              `json:"required_approving_review_count"`
	CodeOwners        bool              `json:"require_code_owner_review"`
	ClassicCodeOwners bool              `json:"require_code_owner_reviews"`
	LastPush          bool              `json:"require_last_push_approval"`
	Teams             []json.RawMessage `json:"required_reviewers"`
}

func (v *reviews) required() bool {
	return v == nil || v.Count == nil || *v.Count != 0 || v.CodeOwners || v.ClassicCodeOwners || v.LastPush || len(v.Teams) > 0
}

var independentReview = errors.New("a different contributor must approve")

func (r *repository) selfApproval(ctx context.Context, branch string) error {
	if branch == "" {
		return stale
	}
	prefix := fmt.Sprintf("repos/%s/%s/", r.owner, r.name)
	ref := url.PathEscape(branch)
	req, err := r.client.NewRequest(ctx, "GET", prefix+"rules/branches/"+ref+"?per_page=100", nil)
	if err != nil {
		return err
	}
	var rules []struct {
		Type       string   `json:"type"`
		Parameters *reviews `json:"parameters"`
	}
	resp, err := r.client.Do(req, &rules)
	if err != nil {
		return err
	}
	if rules == nil || resp.NextPage != 0 {
		return errors.New("incomplete ruleset response")
	}
	for _, rule := range rules {
		if rule.Type == "pull_request" && rule.Parameters.required() {
			return independentReview
		}
	}
	// Active rulesets and classic protection can apply to the same branch.
	req, err = r.protection.NewRequest(ctx, "GET", prefix+"branches/"+ref+"/protection", nil)
	if err != nil {
		return err
	}
	var protection *struct {
		Reviews *reviews `json:"required_pull_request_reviews"`
	}
	_, err = r.protection.Do(req, &protection)
	var apiErr *github.ErrorResponse
	if errors.As(err, &apiErr) && apiErr.Response.StatusCode == http.StatusNotFound && apiErr.Message == "Branch not protected" {
		return nil
	}
	if err != nil {
		return err
	}
	if protection == nil {
		return errors.New("missing branch protection response")
	}
	if protection.Reviews != nil && protection.Reviews.required() {
		return independentReview
	}
	return nil
}
