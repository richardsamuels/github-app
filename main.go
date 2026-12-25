package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v88/github"
)

type repository struct {
	Installation int64  `json:"installation_id"`
	Token        string `json:"token"`
	client       *github.Client
	owner, name  string
	mu           sync.Mutex
}

type server struct {
	appID                int64
	secret, check, label string
	repos                map[string]*repository
}

func main() {
	id, err := strconv.ParseInt(os.Getenv("GITHUB_APP_ID"), 10, 64)
	if err != nil || id <= 0 {
		log.Fatal("invalid GITHUB_APP_ID")
	}
	s := server{appID: id, secret: os.Getenv("WEBHOOK_SECRET"), check: os.Getenv("CHECK_NAME"), label: os.Getenv("BUTTON_LABEL")}
	if s.check == "" {
		s.check = "Manual approval"
	}
	if s.label == "" {
		s.label = "Approve"
	}
	if len(s.secret) < 32 || utf8.RuneCountInString(s.label) > 20 {
		log.Fatal("check WEBHOOK_SECRET and BUTTON_LABEL lengths")
	}
	apps, err := ghinstallation.NewAppsTransportKeyFromFile(http.DefaultTransport, id, os.Getenv("PRIVATE_KEY_FILE"))
	if err != nil {
		log.Fatal("cannot load GitHub App key")
	}
	data, err := os.ReadFile(os.Getenv("REPOSITORIES_FILE"))
	if err != nil || json.Unmarshal(data, &s.repos) != nil || len(s.repos) == 0 {
		log.Fatal("cannot load REPOSITORIES_FILE")
	}
	valid := regexp.MustCompile(`^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$`)
	for full, repo := range s.repos {
		if !valid.MatchString(full) || repo == nil || repo.Installation <= 0 || len(repo.Token) < 32 {
			log.Fatal("invalid repository configuration")
		}
		repo.owner, repo.name, _ = strings.Cut(full, "/")
		if repo.name == "." || repo.name == ".." {
			log.Fatal("invalid repository name")
		}
		tr := ghinstallation.NewFromAppsTransport(apps, repo.Installation)
		repo.client, err = github.NewClient(github.WithHTTPClient(&http.Client{Transport: tr, Timeout: 7 * time.Second}))
		if err != nil {
			log.Fatal(err)
		}
	}
	srv := http.Server{Addr: ":8080", Handler: s.routes(), ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	log.Fatal(srv.ListenAndServe())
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
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || q.PR <= 0 || !validSHA.MatchString(q.SHA) || strings.TrimSpace(q.Summary) == "" || len(q.Summary) > 64000 {
		http.Error(w, "invalid request", 400)
		return
	}
	repo := s.repos[q.Repository]
	if repo == nil || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+repo.Token)) {
		w.WriteHeader(401)
		return
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	run, err := s.ensure(r.Context(), repo, q.PR, q.SHA, q.Summary)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": run.GetID(), "conclusion": run.GetConclusion(), "url": run.GetHTMLURL()})
}

func (s *server) webhook(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	mac := hmac.New(sha256.New, []byte(s.secret))
	mac.Write(payload)
	if !hmac.Equal([]byte(r.Header.Get("X-Hub-Signature-256")), []byte("sha256="+hex.EncodeToString(mac.Sum(nil)))) {
		w.WriteHeader(401)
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
	repo := s.repos[e.GetRepo().GetFullName()]
	if repo == nil || repo.Installation != e.GetInstallation().GetID() || e.GetCheckRun().GetApp().GetID() != s.appID || e.GetSender().GetType() != "User" || e.GetSender().GetID() <= 0 || e.GetSender().GetLogin() == "" {
		w.WriteHeader(403)
		return
	}
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if err := s.approve(r.Context(), repo, &e); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}
