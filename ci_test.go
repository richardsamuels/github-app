package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v88/github"
	"github.com/migueleliasweb/go-github-mock/src/mock"
)

func TestCIScope(t *testing.T) {
	want := `{"repository_ids":[102],"permissions":{"actions":"read","checks":"read","metadata":"read"}}`
	got, err := json.Marshal(ciTokenScope(102))
	if err != nil || string(got) != want {
		t.Errorf("CI token scope %s %v", got, err)
	}
}

func TestCIWebhook(t *testing.T) {
	for _, tc := range []struct {
		name, branch, result, want string
		status                     int
	}{
		{"branch failure", "fix/build", "failure", "failure", 204},
		{"branch green", "fix/build", "success", "", 204},
		{"branch cancelled", "fix/build", "cancelled", "", 204},
		{"PR target", "master", "failure", "", 204},
		{"PR alongside push", "master", "success", "success", 204},
		{"missing workflow", "master", "failure", "", 503},
		{"scheduled", "main", "failure", "failure", 204},
		{"PR failure", "fix/build", "failure", "", 204},
		{"other suite failed", "master", "success", "failure", 204},
		{"pending", "master", "failure", "", 204},
		{"master failed", "master", "timed_out", "failure", 204},
		{"master passed", "master", "success", "success", 204},
		{"alternate default branch", "main", "cancelled", "cancelled", 204},
		{"setup receipt", "master", "failure", "failure", 204},
		{"failed dispatch", "master", "failure", "failure", 503},
		{"wrong ID", "master", "failure", "failure", 503},
		{"redirect", "master", "failure", "failure", 503},
		{"repository changed", "master", "success", "", 204},
		{"installation removed", "master", "success", "", 204},
		{"master moved", "master", "failure", "", 204},
		{"disabled", "master", "failure", "", 204},
		{"untrusted app", "master", "failure", "", 204},
		{"wrong installation", "master", "failure", "", 403},
		{"wrong signature", "master", "failure", "", 401},
		{"GitHub failure", "master", "failure", "", 503},
		{"Paperclip failure", "master", "failure", "failure", 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			suite := object{"id": 123, "app": object{"id": 15368}, "head_sha": headSHA, "head_branch": tc.branch, "conclusion": tc.result, "updated_at": "2026-12-20T10:00:00Z", "status": "completed"}
			trigger := object{"id": 123, "app": object{"id": 15368}, "head_sha": headSHA, "head_branch": tc.branch, "conclusion": "failure", "status": "completed"}
			event := object{"repository": object{"full_name": "org/project", "id": 102}, "installation": object{"id": 20}, "action": "completed", "check_suite": trigger}
			key := "secret"
			switch tc.name {
			case "untrusted app":
				trigger["app"] = object{"id": 10}
			case "wrong installation":
				event["installation"] = object{"id": 0}
			case "wrong signature":
				key = "invalid"
			case "master moved":
				suite["head_sha"] = strings.Repeat("b", 40)
			}
			base := "master"
			if tc.name == "alternate default branch" {
				base = "main"
			}
			match := mock.WithRequestMatchHandler
			client, err := github.NewClient(github.WithHTTPClient(mock.NewMockedHTTPClient(
				match(mock.GetReposByOwnerByRepo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/repos/org/project" {
						t.Errorf("unexpected metadata query %s", r.URL)
					}
					if tc.name == "installation removed" {
						w.WriteHeader(404)
						return
					}
					id := 102
					if tc.name == "repository changed" {
						id = 103
					}
					json.NewEncoder(w).Encode(object{"full_name": "org/project", "id": id, "default_branch": base})
				})),
				match(mock.GetReposActionsRunsByOwnerByRepo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("branch") != tc.branch || r.URL.Query().Get("head_sha") != headSHA {
						t.Errorf("unexpected workflow query %s", r.URL)
					}
					trigger := "push"
					switch tc.name {
					case "PR failure":
						trigger = "pull_request"
					case "PR target":
						trigger = "pull_request_target"
					case "scheduled":
						trigger = "schedule"
					case "missing workflow":
						trigger = ""
					}
					other := "push"
					if tc.name == "PR alongside push" {
						other = "pull_request"
					}
					json.NewEncoder(w).Encode(object{"total_count": 2, "workflow_runs": []object{
						{"check_suite_id": 123, "head_sha": headSHA, "head_branch": tc.branch, "event": trigger},
						{"check_suite_id": 124, "head_sha": headSHA, "head_branch": tc.branch, "event": other},
					}})
				})),
				match(mock.EndpointPattern{Pattern: "/repos/{owner}/{repo}/commits/{ref:.*}/check-suites", Method: "GET"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/repos/org/project/commits/refs/heads/"+tc.branch+"/check-suites" || r.URL.Query().Get("app_id") != "15368" {
						t.Errorf("unexpected suite query %s", r.URL)
					}
					if tc.name == "GitHub failure" {
						w.WriteHeader(503)
						return
					}
					suites := []object{suite}
					if tc.name == "pending" || tc.name == "other suite failed" || tc.name == "PR alongside push" {
						other := object{"id": 124, "app": object{"id": 15368}, "head_sha": headSHA, "head_branch": tc.branch, "status": "completed", "conclusion": "failure"}
						if tc.name == "pending" {
							other["status"] = "in_progress"
						}
						suites = append(suites, other)
					}
					json.NewEncoder(w).Encode(object{"total_count": len(suites), "check_suites": suites})
				})),
			)))
			if err != nil {
				t.Fatal(err)
			}
			ids := make(chan string, 2)
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				id := r.Header.Get("Idempotency-Key")
				mac := hmac.New(sha256.New, []byte("relay"))
				mac.Write(data)
				if r.Method != "POST" || r.URL.Path != "/api/routine-triggers/public/test/fire" || r.Header.Get("Content-Type") != "application/json" ||
					id != fmt.Sprintf("ci-%x", sha256.Sum256(data)) || r.Header.Get("X-Hub-Signature-256") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
					t.Error("invalid Paperclip request")
				}
				var msg ciMessage
				if json.Unmarshal(data, &msg) != nil || msg.Event != "github_ci" || msg.Repository != "org/project" || msg.RepositoryID != 102 || msg.SHA != headSHA || msg.Conclusion != tc.want || msg.Branch != tc.branch || msg.DefaultBranch != base || msg.Updated.IsZero() {
					t.Errorf("unexpected notification %s", data)
				}
				ids <- id
				status := "issue_created"
				switch tc.name {
				case "setup receipt":
					w.WriteHeader(202)
					json.NewEncoder(w).Encode(object{"status": "test_received", "test": true, "routineStarted": false})
					return
				case "Paperclip failure":
					w.WriteHeader(503)
					return
				case "redirect":
					http.Redirect(w, r, "/other", 307)
					return
				case "failed dispatch":
					status = "failed"
				case "wrong ID":
					id = "another"
				}
				w.WriteHeader(202)
				json.NewEncoder(w).Encode(object{"status": status, "idempotencyKey": id})
			}))
			defer hs.Close()
			if tc.name != "disabled" {
				f.server.ci = &ciRelay{config: &ciConfig{URL: hs.URL + "/api/routine-triggers/public/test/fire"}, secret: "relay", client: func(installation, id int64) (*github.Client, error) {
					if installation != 20 || id != 102 {
						t.Errorf("unexpected token scope %d/%d", installation, id)
					}
					return client, nil
				}}
			}
			f.post("/webhook", event, key, tc.status)
			f.post("/webhook", event, key, tc.status)
			if tc.want == "" {
				if len(ids) != 0 {
					t.Error("unexpected notification")
				}
			} else if len(ids) != 2 || <-ids != <-ids {
				t.Error("missing or unstable delivery ID")
			}
			if f.writes != 0 {
				t.Error("modified approval checks")
			}
		})
	}
}

func TestCIRecovery(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	attempt := func(id, age, code int, guid string, retry bool) object {
		return object{"id": id, "guid": guid, "installation_id": 20, "repository_id": 102, "event": "check_suite", "action": "completed", "redelivery": retry, "status_code": code, "delivered_at": now.Add(-time.Duration(age) * time.Minute)}
	}
	wrongRepo := attempt(1, 5, 503, "unexpected", false)
	wrongRepo["repository_id"] = 0
	approval := attempt(2, 5, 503, "approval", false)
	approval["event"] = "check_run"
	page1 := []object{wrongRepo, approval, attempt(3, 1, 503, "recent", false), attempt(4, 3, 204, "ok", true), attempt(5, 3, 503, "backoff", true), attempt(6, 5, 403, "denied", false)}
	page2 := []object{attempt(7, 10, 503, "backoff", false), attempt(8, 10, 503, "ok", false), attempt(9, 11, 0, "recover", false), attempt(10, 51, 503, "expired", false)}
	var calls []string
	match := mock.WithRequestMatchHandler
	client, err := github.NewClient(github.WithHTTPClient(mock.NewMockedHTTPClient(
		match(mock.GetAppHookDeliveries, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("cursor") == "next" {
				json.NewEncoder(w).Encode(page2)
				return
			}
			w.Header().Set("Link", `<https://api.github.com/app/hook/deliveries?cursor=next>; rel="next"`)
			json.NewEncoder(w).Encode(page1)
		})),
		match(mock.PostAppHookDeliveriesAttemptsByDeliveryId, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.URL.Path)
			w.WriteHeader(202)
		})),
	)))
	if err != nil {
		t.Fatal(err)
	}
	c := ciRelay{app: client}
	if err := c.retryFailed(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "/app/hook/deliveries/9/attempts" {
		t.Errorf("redeliveries %v", calls)
	}
	var history []*github.HookDelivery
	for i := range 15 {
		history = append(history, &github.HookDelivery{ID: github.Ptr(int64(i + 1)), GUID: github.Ptr(fmt.Sprint(i)), Event: github.Ptr("check_suite"), Action: github.Ptr("completed"), InstallationID: github.Ptr(int64(20)), RepositoryID: github.Ptr(int64(102)), DeliveredAt: &github.Timestamp{Time: now.Add(-40 * time.Minute)}, Redelivery: github.Ptr(false)})
	}
	if len(c.candidates(history, now)) != 10 {
		t.Error("missing recovery limit")
	}
	for range 4 {
		d := *history[0]
		d.Redelivery = github.Ptr(true)
		history = append(history, &d)
	}
	if ids := c.candidates(append(history[:1:1], history[15:]...), now); len(ids) != 0 {
		t.Error("retried exhausted delivery")
	}
}
