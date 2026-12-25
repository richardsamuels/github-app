package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
)

func (p reviewPR) eligible() bool {
	return p.Open && !p.Fork && !p.Hidden && p.Number > 0 && validCommitID.MatchString(p.HeadSHA)
}

func (r *repository) refresh(ctx context.Context, n int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/prs/%d/refresh", r.konflate, n), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.pushToken)
	resp, err := renderClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("Konflate refresh status %d", resp.StatusCode)
	}
	return nil
}

// On the first successful list, request a fresh render of each open PR.
// Subsequent polls retry only failed submissions. Konflate handles new PRs.
type startupRefresh struct {
	pending map[int]bool
}

func (s *startupRefresh) queue(ctx context.Context, r *repository, prs []reviewPR) error {
	if r.pushToken == "" || (s.pending != nil && len(s.pending) == 0) {
		return nil
	}
	if err := r.verifySource(ctx); err != nil {
		return err
	}
	retry := map[int]bool{}
	for i, p := range prs {
		if !p.eligible() || (s.pending != nil && !s.pending[p.Number]) {
			continue
		}
		if err := r.refresh(ctx, p.Number); err != nil {
			retry[p.Number] = true
			slog.Warn("Konflate refresh will retry", "repository_id", r.ID, "pr", p.Number)
		} else {
			slog.Info("Konflate refresh queued", "repository_id", r.ID, "pr", p.Number)
		}
		// Never publish the pre-refresh snapshot while a request is outstanding.
		prs[i].Status = "pending"
		prs[i].RefreshError = ""
	}
	s.pending = retry
	return nil
}
