package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func konflateTest(t *testing.T) (*fixture, *repository, object, object) {
	f := setup(t)
	r := f.server.repos["org/demo"]
	removed := object{"status": "removed", "parent": "Kustomization flux-system/konflate", "kind": "ConfigMap", "name": "default/konflate-prune-test"}
	diff := object{"prNumber": 7, "headSha": headSHA, "summary": object{"added": 0, "changed": 0, "removed": 1}, "resources": []object{removed}}
	env := object{"status": "ready", "pr": object{"number": 7, "headSha": headSHA, "open": true}, "diff": diff}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/meta", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(object{"forge": "github", "repo": "org/demo"})
	})
	mux.HandleFunc("/api/prs/7/diff", func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(env) })
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	r.konflate = ts.URL
	repo := object{"id": 101, "full_name": "org/demo"}
	event := object{"action": "synchronize", "number": 7, "repository": repo, "installation": object{"id": 20},
		"pull_request": object{"number": 7, "head": object{"sha": headSHA, "repo": repo}, "base": object{"repo": repo}}}
	return f, r, event, env
}

func TestPullReview(t *testing.T) {
	f, r, event, env := konflateTest(t)
	f.post("/webhook", event, "bogus", 401)
	f.post("/webhook", event, "secret", 204)
	f.post("/webhook", event, "secret", 204)
	if f.writes != 1 || f.run["status"] != "in_progress" || f.run["conclusion"] != nil {
		t.Fatal(f.run)
	}
	f.post("/v1/checks", plan("replacement"), "token", 409)
	p := reviewPR{Number: 7, HeadSHA: headSHA, Status: "ready", Open: true}
	sync := func() {
		t.Helper()
		if err := f.server.reconcile(context.Background(), r, p); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	if !strings.Contains(f.run["output"].(object)["summary"].(string), "default/konflate-prune-test") {
		t.Fatal(f.run)
	}
	old := f.click()
	env["diff"].(object)["resources"].([]object)[0]["name"] = "default/updated"
	f.post("/webhook", old, "secret", 409)
	sync()
	f.post("/webhook", old, "secret", 409)
	f.post("/webhook", f.click(), "secret", 204)
	sync()
	f.post("/webhook", event, "secret", 204)
	if f.run["conclusion"] != "success" || f.writes != 4 {
		t.Fatal(f.run)
	}
}

func TestRenderOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, result string
		mutate       func(object)
	}{
		{"no deletion", "success", func(d object) { d["resources"] = []object{}; d["summary"].(object)["removed"] = 0 }},
		{"withheld", "failure", func(d object) { d["withheld"] = 1 }},
		{"partial", "failure", func(d object) { d["truncated"] = 1 }},
		{"failure", "failure", func(d object) { d["failures"] = []object{{}} }},
		{"blocked", "failure", func(d object) { d["warnings"] = []object{{"level": "blocking"}} }},
		{"count mismatch", "failure", func(d object) { d["summary"].(object)["removed"] = 2 }},
		{"missing summary", "failure", func(d object) { delete(d, "summary") }},
		{"missing status", "failure", func(d object) { delete(d["resources"].([]object)[0], "status") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r, _, env := konflateTest(t)
			tc.mutate(env["diff"].(object))
			if err := f.server.reconcile(t.Context(), r, reviewPR{Number: 7, HeadSHA: headSHA, Status: "ready"}); err != nil {
				t.Fatal(err)
			}
			if f.run["conclusion"] != tc.result {
				t.Fatal(f.run)
			}
		})
	}
}
func TestStaleRender(t *testing.T) {
	f, r, event, env := konflateTest(t)
	event["installation"].(object)["id"] = 21
	f.post("/webhook", event, "secret", 403)
	env["diff"].(object)["headSha"] = strings.Repeat("c", 40)
	if err := f.server.reconcile(t.Context(), r, reviewPR{Number: 7, HeadSHA: headSHA, Status: "ready"}); err != stale || f.writes != 0 {
		t.Fatal("stale result accepted")
	}
}

// Match the four withheld parents and the ConfigMap replacement on home-infra #140.
func resumeDiff(d object) {
	names := []string{"kharlan-cert-manager", "kharlan-cert-manager-webhook-linode", "kharlan-letsencrypt-linode", "kharlan-traefik"}
	resources := d["resources"].([]object)
	resources = append(resources, object{"kind": "ConfigMap", "name": "default/new", "status": "added"}, object{"kind": "Deployment", "name": "default/konflate", "status": "changed"})
	var warnings []object
	for _, name := range names {
		id := "flux-system/" + name
		detail := "suspended on base; its 1 rendered resource is left out of the diff"
		if name == "kharlan-traefik" {
			detail = "suspended on base; its 3 rendered resources are left out of the diff"
		}
		resources = append(resources, object{"kind": "Kustomization", "name": id, "status": "changed"})
		warnings = append(warnings, object{"rule": "resumes", "resource": "Kustomization " + id, "level": "caution"},
			object{"rule": "diff-withheld", "resource": "Kustomization " + id, "level": "caution", "detail": detail})
	}
	d["summary"] = object{"added": 1, "changed": 5, "removed": 1}
	d["resources"], d["warnings"], d["withheld"] = resources, warnings, 4
}

func TestResumeReview(t *testing.T) {
	f, r, _, env := konflateTest(t)
	d := env["diff"].(object)
	resumeDiff(d)
	p := reviewPR{Number: 7, HeadSHA: headSHA, Status: "ready"}
	if err := f.server.reconcile(t.Context(), r, p); err != nil {
		t.Fatal(err)
	}
	summary := f.run["output"].(object)["summary"].(string)
	if f.run["conclusion"] != "action_required" || strings.Count(summary, "suspended on base") != 4 || !strings.Contains(summary, "default/konflate-prune-test") {
		t.Fatal(f.run)
	}
	click := f.click()
	warnings := d["warnings"].([]object)
	original := warnings[1]["detail"]
	warnings[1]["detail"] = warnings[7]["detail"]
	f.post("/webhook", click, "secret", 409)
	warnings[1]["detail"] = original
	f.post("/webhook", f.click(), "secret", 204)
	if f.run["conclusion"] != "success" {
		t.Fatal(f.run)
	}
}

func TestWithheldEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(object, []object, []object)
	}{
		{"head suspended", func(_ object, w, r []object) {
			w[1]["detail"] = "suspended on head; its 1 rendered resource is left out of the diff"
		}},
		{"both suspended", func(_ object, w, r []object) {
			w[1]["detail"] = "suspended on base and head; its changes are left out of the diff"
		}},
		{"mixed skipped", func(_ object, w, r []object) {
			w[3]["detail"] = "skipped on base; its 1 rendered resource is left out of the diff"
		}},
		{"wrong parent", func(_ object, w, r []object) { w[0]["resource"] = "Kustomization flux-system/other" }},
		{"missing toggle", func(_ object, w, r []object) { w[0]["rule"] = "suspends" }},
		{"duplicate warning", func(_ object, w, r []object) { w[1] = w[3] }},
		{"duplicate resource", func(_ object, w, r []object) { r[3] = r[4] }},
		{"count mismatch", func(d object, w, r []object) { d["withheld"] = 3 }},
		{"actual failure", func(d object, w, r []object) { d["failures"] = []object{{}} }},
		{"truncated", func(d object, w, r []object) { d["truncated"] = 1 }},
		{"blocking", func(d object, w, r []object) { d["warnings"] = append(w, object{"level": "blocking"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, r, _, env := konflateTest(t)
			d := env["diff"].(object)
			resumeDiff(d)
			tc.mutate(d, d["warnings"].([]object), d["resources"].([]object))
			if _, _, err := r.plan(t.Context(), 7, headSHA); err != incomplete {
				t.Fatal(err)
			}
		})
	}
}

func TestResumesWithoutDeletionsNeedReview(t *testing.T) {
	_, r, _, env := konflateTest(t)
	d := env["diff"].(object)
	resumeDiff(d)
	d["resources"] = d["resources"].([]object)[1:]
	d["summary"].(object)["removed"] = 0
	state, summary, err := r.plan(t.Context(), 7, headSHA)
	if err != nil || state != "action_required" || strings.Contains(summary, "Proposed deletions") {
		t.Fatal(state, summary, err)
	}
}
