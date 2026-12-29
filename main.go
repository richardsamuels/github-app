package main

import (
	"crypto/hmac"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/go-github/v88/github"
)

type repository struct {
	konflate     string
	pushToken    string
	skipUnpruned bool
	ID           int64
	protection   *github.Client
	deliveries   [256]string
	next         int
	Installation int64
	Token        string
	client       *github.Client
	owner, name  string
	mu           sync.Mutex
}

type server struct {
	ci                   *ciRelay
	appID                int64
	secret, check, label string
	repos                map[string]*repository
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	path := flag.String("config", "config.toml", "TOML configuration path")
	flag.Parse()
	c, err := readConfig(*path)
	if err != nil {
		slog.Error("startup failed", "error", err)
		os.Exit(1)
	}
	s, err := newServer(c)
	if err != nil {
		slog.Error("startup failed", "error", err)
		os.Exit(1)
	}
	if s.ci != nil {
		go s.ci.recoverDeliveries()
	}
	for _, repo := range s.repos {
		if repo.konflate != "" {
			go s.follow(repo)
		}
	}
	srv := http.Server{Addr: ":8080", Handler: s.routes(), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	slog.Info("listening", "address", srv.Addr, "repositories", len(s.repos))
	slog.Error("server stopped", "error", srv.ListenAndServe())
	os.Exit(1)
}

func (s *server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	m.HandleFunc("POST /v1/checks", s.request)
	m.HandleFunc("POST /webhook", s.webhook)
	return http.TimeoutHandler(m, 8*time.Second, "timeout")
}

func (s *server) request(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Repository string `json:"repository"`
		PR         int    `json:"pull_request"`
		SHA        string `json:"sha"`
		Summary    string `json:"summary"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || q.PR <= 0 || !validCommitID.MatchString(q.SHA) || strings.TrimSpace(q.Summary) == "" || len(q.Summary) > 64000 {
		http.Error(w, "invalid request", 400)
		return
	}
	repo := s.repos[q.Repository]
	if repo == nil || len(r.Header.Values("Authorization")) != 1 || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+repo.Token)) {
		slog.Warn("request authentication failed", "peer", r.RemoteAddr)
		w.WriteHeader(401)
		return
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.konflate != "" {
		http.Error(w, "Konflate manages this repository", 409)
		return
	}
	run, err := s.publish(r.Context(), repo, q.PR, q.SHA, "action_required", q.Summary)
	if err != nil {
		failure(w, err)
		return
	}
	slog.Info("check requested", "repository", q.Repository, "pr", q.PR, "sha", q.SHA, "conclusion", run.GetConclusion())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": run.GetID(), "conclusion": run.GetConclusion(), "url": run.GetHTMLURL()})
}

func (s *server) webhook(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	if !validSignature(r.Header, payload, []byte(s.secret)) {
		slog.Warn("invalid webhook signature", "peer", r.RemoteAddr)
		w.WriteHeader(401)
		return
	}
	if s.ci != nil && r.Header.Get("X-GitHub-Event") == "check_suite" {
		w.WriteHeader(s.ci.handle(r.Context(), payload))
		return
	}
	event := r.Header.Get("X-GitHub-Event")
	if event == "pull_request" || event == "pull_request_review" {
		status := http.StatusNoContent
		if s.ci != nil && s.ci.config.Plugin {
			status = s.ci.pullEvent(r.Context(), event, payload)
		}
		if event == "pull_request" {
			s.opened(w, r, payload, status)
		} else {
			w.WriteHeader(status)
		}
		return
	}
	if r.Header.Get("X-GitHub-Event") != "check_run" {
		w.WriteHeader(204)
		return
	}
	var e github.CheckRunEvent
	if json.Unmarshal(payload, &e) != nil {
		w.WriteHeader(400)
		return
	}
	if e.GetAction() != "requested_action" {
		w.WriteHeader(204)
		return
	}
	delivery := github.DeliveryID(r)
	if delivery == "" || len(delivery) > 128 || len(r.Header.Values("X-GitHub-Delivery")) != 1 {
		w.WriteHeader(400)
		return
	}
	audit := slog.With("delivery", delivery, "repository_id", e.GetRepo().GetID(), "installation_id", e.GetInstallation().GetID(), "actor_id", e.GetSender().GetID(), "check_id", e.GetCheckRun().GetID())
	repo := s.repos[e.GetRepo().GetFullName()]
	if repo == nil || repo.ID != e.GetRepo().GetID() || repo.Installation != e.GetInstallation().GetID() || e.GetCheckRun().GetApp().GetID() != s.appID || e.GetSender().GetType() != "User" || e.GetSender().GetID() <= 0 || e.GetSender().GetLogin() == "" {
		audit.Warn("unauthorized webhook")
		w.WriteHeader(403)
		return
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	// Remember successful deliveries only. Failed requests can be redelivered.
	// The check's current state and nonce remain authoritative after a restart.
	for _, id := range repo.deliveries {
		if id == delivery {
			audit.Info("duplicate delivery")
			w.WriteHeader(204)
			return
		}
	}
	if err := s.approve(r.Context(), repo, &e); err != nil {
		audit.Warn("approval rejected")
		failure(w, err)
		return
	}
	repo.deliveries[repo.next] = delivery
	repo.next = (repo.next + 1) % len(repo.deliveries)
	audit.Info("check approved")
	w.WriteHeader(204)
}

// Algorithm-specific headers take precedence. Never retry a failed signature
// against a weaker header. The generic header carries its own algorithm prefix.
func validSignature(headers http.Header, body, secret []byte) bool {
	for _, h := range []struct{ header, prefix string }{
		{"X-Hub-Signature-512", "sha512="},
		{github.SHA256SignatureHeader, "sha256="},
		{github.SHA1SignatureHeader, ""},
	} {
		values := headers.Values(h.header)
		if len(values) == 0 {
			continue
		}
		return len(values) == 1 && strings.HasPrefix(values[0], h.prefix) && github.ValidateSignature(values[0], body, secret) == nil
	}
	return false
}
