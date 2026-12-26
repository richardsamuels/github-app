package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/go-github/v88/github"
)

// GitHub retains the attempt history and reuses the GUID across redeliveries.
// Keep automatic retries within Hermes's one-hour duplicate window.
const retryWindow = 50 * time.Minute

func (c *ciRelay) recoverDeliveries() {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		if err := c.retryFailed(ctx, time.Now()); err != nil {
			slog.Warn("CI webhook recovery incomplete")
		}
		cancel()
		time.Sleep(2 * time.Minute)
	}
}

func (c *ciRelay) retryFailed(ctx context.Context, now time.Time) error {
	opts := &github.ListCursorOptions{PerPage: 100}
	var history []*github.HookDelivery
	for range 5 {
		page, resp, err := c.app.Apps.ListHookDeliveries(ctx, opts)
		if err != nil {
			return err
		}
		history = append(history, page...)
		if len(page) == 0 || resp.Cursor == "" || now.Sub(page[len(page)-1].GetDeliveredAt().Time) > retryWindow {
			break
		}
		opts.Cursor = resp.Cursor
	}
	for _, id := range c.candidates(history, now) {
		if _, resp, err := c.app.Apps.RedeliverHookDelivery(ctx, id); err != nil && (resp == nil || resp.StatusCode != 202) {
			slog.Warn("GitHub CI redelivery failed", "delivery_id", id)
			return err
		}
		slog.Info("GitHub CI redelivery requested", "delivery_id", id)
	}
	return nil
}

func (c *ciRelay) candidates(history []*github.HookDelivery, now time.Time) []int64 {
	type attempts struct {
		original, latest *github.HookDelivery
		count            int
		success          bool
	}
	byGUID := map[string]*attempts{}
	for _, d := range history {
		if d.GetEvent() != "check_suite" || d.GetAction() != "completed" || d.GetGUID() == "" ||
			d.GetID() <= 0 || d.Redelivery == nil || d.DeliveredAt == nil {
			continue
		}
		for _, r := range c.config.Repos {
			if r.ID != d.GetRepositoryID() || r.Installation != d.GetInstallationID() {
				continue
			}
			a := byGUID[d.GetGUID()]
			if a == nil {
				a = &attempts{}
				byGUID[d.GetGUID()] = a
			}
			a.count++
			if !d.GetRedelivery() {
				a.original = d
			}
			if a.latest == nil || d.DeliveredAt.After(a.latest.DeliveredAt.Time) {
				a.latest = d
			}
			if code := d.GetStatusCode(); code >= 200 && code < 300 {
				a.success = true
			}
			break
		}
	}
	var ids []int64
	for _, a := range byGUID {
		if a.original == nil || a.success || a.count > 4 || now.Sub(a.original.DeliveredAt.Time) > retryWindow {
			continue
		}
		code := a.latest.GetStatusCode()
		if code != 0 && code != 408 && code != 429 && code < 500 {
			continue
		}
		if now.Sub(a.latest.DeliveredAt.Time) < time.Minute<<a.count {
			continue
		}
		ids = append(ids, a.original.GetID())
		if len(ids) == 10 {
			break
		}
	}
	return ids
}
