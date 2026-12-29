package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v88/github"
	"github.com/migueleliasweb/go-github-mock/src/mock"
)

type object = map[string]any

var headSHA = strings.Repeat("a", 40)

type fixture struct {
	server                                *server
	repoID                                int
	delivery                              string
	runs                                  map[string]object
	author                                int
	rules                                 []object
	protection                            object
	ruleStatus, classicStatus             int
	t                                     *testing.T
	handler                               http.Handler
	run                                   object
	head, base, permission, state, source string
	writes                                int
}

func setup(t *testing.T) *fixture {
	f := &fixture{t: t, repoID: 101, runs: make(map[string]object), author: 99, rules: []object{}, classicStatus: 404, protection: object{"message": "Branch not protected"}, head: headSHA, base: strings.Repeat("b", 40), permission: "write", state: "open", source: "org/demo"}
	match := mock.WithRequestMatchHandler
	httpClient := mock.NewMockedHTTPClient(
		match(mock.GetReposRulesBranchesByOwnerByRepoByBranch, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/org/demo/rules/branches/release" {
				t.Errorf("wrong rules path %s", r.URL.Path)
			}
			if f.ruleStatus != 0 {
				w.WriteHeader(f.ruleStatus)
			}
			json.NewEncoder(w).Encode(f.rules)
		})),
		match(mock.GetReposBranchesProtectionByOwnerByRepoByBranch, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/org/demo/branches/release/protection" {
				t.Errorf("wrong protection path %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.classicStatus)
			json.NewEncoder(w).Encode(f.protection)
		})),
		match(mock.GetReposPullsByOwnerByRepoByPullNumber, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/org/demo/pulls/7" {
				t.Errorf("wrong PR %s", r.URL.Path)
			}
			json.NewEncoder(w).Encode(object{"user": object{"id": f.author}, "state": f.state, "head": object{"sha": f.head, "repo": object{"id": f.repoID, "full_name": f.source}}, "base": object{"sha": f.base, "ref": "release", "repo": object{"id": f.repoID}}})
		})),
		match(mock.GetReposCommitsCheckRunsByOwnerByRepoByRef, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("check_name") != "Manual approval" || r.URL.Query().Get("app_id") != "10" {
				t.Errorf("unexpected lookup %s", r.URL)
			}
			runs := []object{}
			sha := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/org/demo/commits/"), "/check-runs")
			if current := f.runs[sha]; current != nil {
				runs = append(runs, current)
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
	s := server{appID: 10, secret: "secret", check: "Manual approval", label: "Approve", repos: map[string]*repository{"org/demo": {ID: 101, protection: client, Installation: 20, Token: "token", client: client, owner: "org", name: "demo"}}}
	f.server = &s
	f.handler = s.routes()
	return f
}

func (f *fixture) write(w http.ResponseWriter, r *http.Request) {
	f.writes++
	if r.Method == "POST" {
		if f.runs[f.head] != nil {
			f.t.Error("duplicate check")
		}
		f.run = object{"id": 30 + len(f.runs), "app": object{"id": 10}}
		f.runs[f.head] = f.run
	} else if r.URL.Path != fmt.Sprintf("/repos/org/demo/check-runs/%v", f.run["id"]) {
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
		if _, review := body["review"]; review {
			req.Header.Set("X-GitHub-Event", "pull_request_review")
		} else if _, pr := body["pull_request"]; pr {
			req.Header.Set("X-GitHub-Event", "pull_request")
		} else if _, suite := body["check_suite"]; suite {
			req.Header.Set("X-GitHub-Event", "check_suite")
		} else {
			req.Header.Set("X-GitHub-Event", "check_run")
		}
		id := f.delivery
		if id == "" {
			id = fmt.Sprint(f.writes)
		}
		req.Header.Set("X-GitHub-Delivery", id)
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
		"repository": object{"id": 101, "full_name": "org/demo"}, "installation": object{"id": 20},
		"check_run":        object{"app": object{"id": 10}, "id": f.run["id"], "head_sha": f.run["head_sha"], "external_id": f.run["external_id"]},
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
		{"different repository ID", 403, func(f *fixture, e object) { e["repository"].(object)["id"] = 102 }},
		{"reused repository name", 409, func(f *fixture, e object) { f.repoID = 102 }},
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

func TestSelfApproval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		want   int
		change func(*fixture)
	}{
		{"unprotected", 204, func(f *fixture) {}},
		{"PR required without reviewers", 204, func(f *fixture) { f.rules = []object{prRule(0)} }},
		{"required approval", 403, func(f *fixture) { f.rules = []object{prRule(0), prRule(1)} }},
		{"code owners", 403, func(f *fixture) {
			rule := prRule(0)
			rule["parameters"].(object)["require_code_owner_review"] = true
			f.rules = []object{rule}
		}},
		{"last push", 403, func(f *fixture) {
			rule := prRule(0)
			rule["parameters"].(object)["require_last_push_approval"] = true
			f.rules = []object{rule}
		}},
		{"classic", 403, func(f *fixture) {
			f.classicStatus = 200
			f.protection = object{"required_pull_request_reviews": object{"required_approving_review_count": 1}}
		}},
		{"classic without reviews", 204, func(f *fixture) { f.classicStatus = 200; f.protection = object{"required_pull_request_reviews": nil} }},
		{"another writer", 204, func(f *fixture) { f.author = 99; f.rules = []object{prRule(1)}; f.classicStatus = 403 }},
		{"unknown author", 409, func(f *fixture) { f.author = 0 }},
		{"rules unavailable", 502, func(f *fixture) { f.ruleStatus = 503 }},
		{"access denied", 502, func(f *fixture) { f.classicStatus = 403 }},
		{"ambiguous 404", 502, func(f *fixture) { f.protection = object{"message": "Not Found"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.author = 42
			f.post("/v1/checks", plan("review"), "token", 200)
			tc.change(f)
			f.post("/webhook", f.click(), "secret", tc.want)
			if (f.run["conclusion"] == "success") != (tc.want == 204) {
				t.Fatal(f.run)
			}
		})
	}
}

func prRule(count int) object {
	return object{"type": "pull_request", "parameters": object{"required_approving_review_count": count}}
}

func TestNewCommitNeedsApproval(t *testing.T) {
	for _, size := range []int{40, 64} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			f := setup(t)
			f.head = strings.Repeat("a", size)
			f.base = strings.Repeat("b", size)
			q := plan("same summary")
			q["sha"] = f.head
			f.post("/v1/checks", q, "token", 200)
			old := f.click()
			f.post("/webhook", old, "secret", 204)
			previous := f.run
			f.head = f.head[:size-1] + "c"
			f.post("/v1/checks", q, "token", 409)
			q["sha"] = f.head
			f.post("/v1/checks", q, "token", 200)
			f.post("/webhook", old, "secret", 409)
			if previous["conclusion"] != "success" || previous["id"] == f.run["id"] || f.run["head_sha"] != f.head || f.run["conclusion"] != "action_required" {
				t.Fatal("new commit must have a separate blocking check")
			}
			f.post("/webhook", f.click(), "secret", 204)
		})
	}
}

func TestFullCommitIDs(t *testing.T) {
	f := setup(t)
	f.head = headSHA + strings.Repeat("c", 24)
	f.base = strings.Repeat("b", 64)
	q := plan("review")
	// A 40-character prefix is a valid SHA-1 ID but cannot identify this SHA-256 head.
	f.post("/v1/checks", q, "token", 409)
	for _, invalid := range []string{f.head[:39], f.head[:41], f.head[:63], f.head + "0", f.head[:63] + "z"} {
		q["sha"] = invalid
		f.post("/v1/checks", q, "token", 400)
	}
	q["sha"] = f.head
	f.post("/v1/checks", q, "token", 200)
	click := f.click()
	click["check_run"].(object)["head_sha"] = headSHA
	f.post("/webhook", click, "secret", 409)
	f.base = f.base[:63] + "d"
	f.post("/webhook", f.click(), "secret", 409)
	if f.writes != 1 {
		t.Fatal("unexpected approval after a partial commit match")
	}
}

func TestWebhookSignatures(t *testing.T) {
	payload, key := []byte("payload"), []byte("key")
	legacy := hmac.New(sha1.New, key)
	legacy.Write(payload)
	modern := hmac.New(sha256.New, key)
	modern.Write(payload)
	extended := hmac.New(sha512.New, key)
	extended.Write(payload)
	c := fmt.Sprintf("sha512=%x", extended.Sum(nil))
	a := fmt.Sprintf("sha1=%x", legacy.Sum(nil))
	b := fmt.Sprintf("sha256=%x", modern.Sum(nil))
	for _, tc := range []struct {
		name           string
		legacy, modern []string
		want           bool
	}{
		{"missing", nil, nil, false},
		{"generic SHA-256", []string{b}, nil, true},
		{"generic SHA-512", []string{c}, nil, true},
		{"unsupported", []string{"unknown=bad"}, nil, false},
		{"legacy", []string{a}, nil, true},
		{"modern", nil, []string{b}, true},
		{"both", []string{a}, []string{b}, true},
		{"invalid legacy", []string{"sha1=bad"}, nil, false},
		{"invalid modern", []string{a}, []string{"sha256=bad"}, false},
		{"empty modern", []string{a}, []string{""}, false},
		{"wrong algorithm", nil, []string{a}, false},
		{"duplicate", nil, []string{b, b}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tc.legacy {
				h.Add("X-Hub-Signature", v)
			}
			for _, v := range tc.modern {
				h.Add("X-Hub-Signature-256", v)
			}
			if validSignature(h, payload, key) != tc.want || validSignature(h, []byte("changed"), key) {
				t.Error("unexpected signature validation")
			}
		})
	}
}

func TestSHA512Header(t *testing.T) {
	payload, key := []byte("event"), []byte("key")
	mac := hmac.New(sha512.New, key)
	mac.Write(payload)
	sig := fmt.Sprintf("sha512=%x", mac.Sum(nil))
	other := hmac.New(sha256.New, key)
	other.Write(payload)
	fallback := fmt.Sprintf("sha256=%x", other.Sum(nil))
	for _, tc := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"valid", []string{sig}, true},
		{"duplicate", []string{sig, sig}, false},
		{"wrong algorithm", []string{fallback}, false},
		{"invalid with valid fallback", []string{"sha512=bad"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			headers.Set("X-Hub-Signature-256", fallback)
			for _, v := range tc.values {
				headers.Add("X-Hub-Signature-512", v)
			}
			if validSignature(headers, payload, key) != tc.want || validSignature(headers, []byte("changed"), key) {
				t.Error("unexpected SHA-512 signature result")
			}
		})
	}
}

func TestRedelivery(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("review"), "token", 200)
	click := f.click()
	f.delivery = "same-delivery"
	f.permission = "unavailable"
	f.post("/webhook", click, "secret", 502)
	f.permission = "write"
	f.post("/webhook", click, "secret", 204)
	f.post("/webhook", click, "secret", 204)
	if f.writes != 2 || f.run["conclusion"] != "success" {
		t.Fatal("expected exactly one approval")
	}
	f.delivery = "another-delivery"
	f.post("/webhook", click, "secret", 409)
}

func TestDeliveryRequired(t *testing.T) {
	f := setup(t)
	f.post("/v1/checks", plan("review"), "token", 200)
	body, err := json.Marshal(f.click())
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write(body)
	for _, ids := range [][]string{nil, {"one", "two"}, {strings.Repeat("x", 129)}} {
		req := httptest.NewRequest("POST", "/webhook", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", "check_run")
		req.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
		for _, id := range ids {
			req.Header.Add("X-GitHub-Delivery", id)
		}
		res := httptest.NewRecorder()
		f.handler.ServeHTTP(res, req)
		if res.Code != 400 || f.writes != 1 {
			t.Fatal("accepted invalid delivery ID")
		}
	}
}

func TestRateLimits(t *testing.T) {
	for _, tc := range []struct {
		err     error
		seconds string
	}{
		{&github.RateLimitError{Rate: github.Rate{Reset: github.Timestamp{Time: time.Now().Add(90 * time.Second)}}}, "90"},
		{&github.AbuseRateLimitError{RetryAfter: github.Ptr(13 * time.Second)}, "13"},
		{&github.AbuseRateLimitError{}, "60"},
	} {
		res := httptest.NewRecorder()
		failure(res, tc.err)
		if res.Code != 429 || res.Header().Get("Retry-After") != tc.seconds {
			t.Errorf("got %d, retry %s", res.Code, res.Header().Get("Retry-After"))
		}
	}
}
