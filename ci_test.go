package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
	want := `{"repository_ids":[102],"permissions":{"checks":"read","metadata":"read","pull_requests":"read"}}`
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
		{"PR failure", "fix/build", "failure", "failure", 204},
		{"rerun passed", "fix/build", "success", "success", 204},
		{"other suite failed", "fix/build", "success", "failure", 204},
		{"pending", "fix/build", "failure", "", 204},
		{"old SHA", "fix/build", "failure", "", 204},
		{"fork", "fix/build", "failure", "", 204},
		{"closed", "fix/build", "success", "", 204},
		{"master failed", "master", "timed_out", "failure", 204},
		{"master passed", "master", "success", "success", 204},
		{"alternate default branch", "main", "cancelled", "cancelled", 204},
		{"script ignored", "master", "success", "success", 204},
		{"unknown reason", "master", "success", "success", 503},
		{"wrong route", "master", "success", "success", 503},
		{"wrong ID", "master", "success", "success", 503},
		{"repository changed", "master", "success", "", 204},
		{"installation removed", "master", "success", "", 204},
		{"master moved", "master", "failure", "", 204},
		{"disabled", "master", "failure", "", 204},
		{"untrusted app", "master", "failure", "", 204},
		{"wrong installation", "master", "failure", "", 403},
		{"wrong signature", "master", "failure", "", 401},
		{"GitHub failure", "master", "failure", "", 503},
		{"Hermes failure", "master", "failure", "failure", 503},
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
				match(mock.GetReposPullsByOwnerByRepo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					q := r.URL.Query()
					if q.Get("head") != "org:fix/build" || q.Get("base") != "master" || q.Get("state") != "open" {
						t.Errorf("unexpected PR query %s", r.URL)
					}
					head := object{"repo": object{"id": 102}, "ref": tc.branch, "sha": headSHA}
					pr := object{"number": 31, "state": "open", "head": head, "base": object{"repo": object{"id": 102}, "ref": "master"}}
					switch tc.name {
					case "fork":
						head["repo"] = object{"id": 103}
					case "old SHA":
						head["sha"] = strings.Repeat("b", 40)
					case "closed":
						pr["state"] = "closed"
					}
					json.NewEncoder(w).Encode([]object{pr})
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
					if tc.name == "pending" || tc.name == "other suite failed" {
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
				id, ts := r.Header.Get("Webhook-Id"), r.Header.Get("Webhook-Timestamp")
				mac := hmac.New(sha256.New, []byte("relay"))
				mac.Write(append([]byte(id+"."+ts+"."), data...))
				if ts == "" || id != fmt.Sprintf("ci-%x", sha256.Sum256(data)) || r.Header.Get("Webhook-Signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
					t.Error("invalid signature")
				}
				var msg ciMessage
				if json.Unmarshal(data, &msg) != nil || msg.Event != "github_ci" || msg.Repository != "org/project" || msg.RepositoryID != 102 || msg.SHA != headSHA || msg.Conclusion != tc.want || msg.Branch != base || msg.Updated.IsZero() || (tc.branch == base && msg.Pull != 0) || (tc.branch != base && msg.Pull != 31) {
					t.Errorf("unexpected notification %s", data)
				}
				ids <- id
				if tc.name == "Hermes failure" {
					w.WriteHeader(202)
					return
				}
				switch tc.name {
				case "script ignored", "unknown reason", "wrong route":
					result := object{"status": "ignored", "reason": "script", "route": "ci"}
					if tc.name == "unknown reason" {
						result["reason"] = "other"
					}
					if tc.name == "wrong route" {
						result["route"] = "other"
					}
					json.NewEncoder(w).Encode(result)
					return
				case "wrong ID":
					id = "another"
				}
				status := "accepted"
				if len(ids) == 1 {
					w.WriteHeader(202)
				} else {
					status = "duplicate"
				}
				json.NewEncoder(w).Encode(object{"status": status, "delivery_id": id})
			}))
			defer hs.Close()
			if tc.name != "disabled" {
				f.server.ci = &ciRelay{config: &ciConfig{URL: hs.URL + "/p/morgan/webhooks/ci"}, secret: "relay", client: func(installation, id int64) (*github.Client, error) {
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
