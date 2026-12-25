package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-github/v88/github"
	"github.com/migueleliasweb/go-github-mock/src/mock"
)

type object = map[string]any

var headSHA = strings.Repeat("a", 40)

type fixture struct {
	t                                     *testing.T
	handler                               http.Handler
	run                                   object
	head, base, permission, state, source string
	writes                                int
}

func setup(t *testing.T) *fixture {
	f := &fixture{t: t, head: headSHA, base: strings.Repeat("b", 40), permission: "write", state: "open", source: "org/demo"}
	match := mock.WithRequestMatchHandler
	httpClient := mock.NewMockedHTTPClient(
		match(mock.GetReposPullsByOwnerByRepoByPullNumber, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/org/demo/pulls/7" {
				t.Errorf("wrong PR %s", r.URL.Path)
			}
			json.NewEncoder(w).Encode(object{"state": f.state, "head": object{"sha": f.head, "repo": object{"full_name": f.source}}, "base": object{"sha": f.base}})
		})),
		match(mock.GetReposCommitsCheckRunsByOwnerByRepoByRef, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("check_name") != "Manual approval" || r.URL.Query().Get("app_id") != "10" || !strings.Contains(r.URL.Path, headSHA) {
				t.Errorf("unexpected lookup %s", r.URL)
			}
			runs := []object{}
			if f.run != nil {
				runs = append(runs, f.run)
			}
			json.NewEncoder(w).Encode(object{"total_count": len(runs), "check_runs": runs})
		})),
		match(mock.GetReposCollaboratorsPermissionByOwnerByRepoByUsername, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if f.permission == "unavailable" {
				http.Error(w, "unavailable", 503)
				return
			}
			if r.URL.Path != "/repos/org/demo/collaborators/alex/permission" {
				t.Errorf("wrong user %s", r.URL.Path)
			}
			json.NewEncoder(w).Encode(object{"permission": f.permission, "user": object{"id": 42}})
		})),
		match(mock.PostReposCheckRunsByOwnerByRepo, http.HandlerFunc(f.write)),
		match(mock.PatchReposCheckRunsByOwnerByRepoByCheckRunId, http.HandlerFunc(f.write)),
	)
	client, err := github.NewClient(github.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatal(err)
	}
	s := server{appID: 10, secret: "secret", check: "Manual approval", label: "Approve", repos: map[string]*repository{"org/demo": {Installation: 20, Token: "token", client: client, owner: "org", name: "demo"}}}
	f.handler = s.routes()
	return f
}

func (f *fixture) write(w http.ResponseWriter, r *http.Request) {
	f.writes++
	if r.Method == "POST" {
		if f.run != nil {
			f.t.Error("duplicate check")
		}
		f.run = object{"id": 30, "app": object{"id": 10}}
	} else if r.URL.Path != "/repos/org/demo/check-runs/30" {
		f.t.Errorf("unexpected update %s", r.URL.Path)
	}
	if err := json.NewDecoder(r.Body).Decode(&f.run); err != nil {
		f.t.Error(err)
	}
	json.NewEncoder(w).Encode(f.run)
}

func (f *fixture) post(path string, body object, key string, want int) {
	f.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(data))
	if path == "/webhook" {
		h := hmac.New(sha256.New, []byte(key))
		h.Write(data)
		req.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", h.Sum(nil)))
		req.Header.Set("X-GitHub-Event", "check_run")
	} else {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res := httptest.NewRecorder()
	f.handler.ServeHTTP(res, req)
	if res.Code != want {
		f.t.Fatalf("%s returned %d, want %d: %s", path, res.Code, want, res.Body.String())
	}
}

func plan(summary string) object {
	return object{"repository": "org/demo", "pull_request": 7, "sha": headSHA, "summary": summary}
}

func (f *fixture) click() object {
	action := f.run["actions"].([]any)[0].(object)
	if action["label"] != "Approve" || f.run["conclusion"] != "action_required" || f.run["status"] != "completed" {
		f.t.Fatal(f.run)
	}
	return object{"action": "requested_action", "sender": object{"login": "alex", "id": 42, "type": "User"},
		"repository": object{"full_name": "org/demo"}, "installation": object{"id": 20},
		"check_run":        object{"app": object{"id": 10}, "id": 30, "head_sha": headSHA, "external_id": f.run["external_id"]},
		"requested_action": object{"identifier": action["identifier"]}}
}

func TestReview(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("first"), "token", 200)
	click := f.click()
	f.post("/v1/checks", plan("first"), "token", 200)
	f.post("/webhook", click, "secret", 204)
	f.post("/webhook", click, "secret", 409)
	f.post("/v1/checks", plan("first"), "token", 200)
	if f.writes != 2 || f.run["conclusion"] != "success" || len(f.run["actions"].([]any)) != 0 || f.run["output"].(object)["title"] != "Approved by @alex" {
		t.Fatal(f.run)
	}
	f.post("/v1/checks", plan("second"), "token", 200)
	f.post("/webhook", click, "secret", 409)
	f.post("/v1/checks", plan("first"), "token", 200)
	f.post("/webhook", click, "secret", 409)
	f.permission = "admin"
	f.post("/webhook", f.click(), "secret", 204)
	if f.writes != 5 {
		t.Fatal(f.writes)
	}
}

func TestDenied(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		change func(*fixture, object)
	}{
		{"read", 403, func(f *fixture, e object) { f.permission = "read" }},
		{"bot", 403, func(f *fixture, e object) { e["sender"].(object)["type"] = "Bot" }},
		{"wrong account", 403, func(f *fixture, e object) { e["sender"].(object)["id"] = 43 }},
		{"another installation", 403, func(f *fixture, e object) { e["installation"].(object)["id"] = 21 }},
		{"another app", 403, func(f *fixture, e object) { e["check_run"].(object)["app"] = object{"id": 11} }},
		{"another repo", 403, func(f *fixture, e object) { e["repository"].(object)["full_name"] = "org/other" }},
		{"old button", 409, func(f *fixture, e object) { e["requested_action"].(object)["identifier"] = strings.Repeat("x", 20) }},
		{"new head", 409, func(f *fixture, e object) { f.head = f.base }},
		{"new base", 409, func(f *fixture, e object) { f.base = f.head }},
		{"closed", 409, func(f *fixture, e object) { f.state = "closed" }},
		{"fork", 409, func(f *fixture, e object) { f.source = "fork/demo" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.post("/v1/checks", plan("review"), "token", 200)
			click := f.click()
			tc.change(f, click)
			f.post("/webhook", click, "secret", tc.code)
			if f.writes != 1 {
				t.Fatal("unexpected check update")
			}
		})
	}
}

func TestAuthentication(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("review"), "incorrect", 401)
	f.post("/v1/checks", plan(""), "token", 400)
	f.post("/v1/checks", plan("review"), "token", 200)
	click := f.click()
	f.post("/webhook", click, "incorrect", 401)
	click["action"] = "rerequested"
	f.post("/webhook", click, "secret", 204)
	if f.writes != 1 {
		t.Fatal("unexpected check update")
	}
}

func TestConcurrentRetries(t *testing.T) {
	f := setup(t)
	for range 8 {
		t.Run("retry", func(t *testing.T) {
			t.Parallel()
			data, _ := json.Marshal(plan("same plan"))
			req := httptest.NewRequest("POST", "/v1/checks", bytes.NewReader(data))
			req.Header.Set("Authorization", "Bearer token")
			res := httptest.NewRecorder()
			f.handler.ServeHTTP(res, req)
			if res.Code != 200 {
				t.Errorf("retry returned %d", res.Code)
			}
		})
	}
	t.Cleanup(func() {
		if f.writes != 1 {
			t.Errorf("got %d writes, want one", f.writes)
		}
	})
}

func TestPermissionLookupFailure(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("review"), "token", 200)
	f.permission = "unavailable"
	f.post("/webhook", f.click(), "secret", 502)
	if f.writes != 1 {
		t.Fatal("unexpected approval")
	}
}

func TestBaseRefresh(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("review"), "token", 200)
	click := f.click()
	f.post("/webhook", click, "secret", 204)
	f.base = strings.Repeat("c", 40)
	f.post("/v1/checks", plan("review"), "token", 200)
	f.post("/webhook", click, "secret", 409)
	f.post("/webhook", f.click(), "secret", 204)
	if f.writes != 4 {
		t.Fatal(f.writes)
	}
}
