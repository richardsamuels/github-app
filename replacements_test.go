package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Replay a local Konflate DiffResult without checking private manifests into Git.
func TestReplacementOnlyRender(t *testing.T) {
	path := os.Getenv("KONFLATE_REPLACEMENT_DIFF")
	if path == "" {
		t.Skip("set KONFLATE_REPLACEMENT_DIFF to replay a replacement-only plan")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env render
	if err := json.Unmarshal(raw, &env.Diff); err != nil {
		t.Fatal(err)
	}
	env.Status = "ready"
	env.PR.Open = true
	env.PR.Number = env.Diff.PRNumber
	env.PR.HeadSHA = env.Diff.HeadSHA
	state, summary, err := env.plan(env.PR.Number, env.PR.HeadSHA, false)
	if err != nil || state != "success" || !strings.Contains(summary, "Generated ConfigMap replacements") {
		t.Fatalf("result %s, %v, %s", state, err, summary)
	}
}

// Kustomize configMapGenerator with the literal version=before or version=after.
const (
	oldMap = "example-f5cbm4kc99"
	newMap = "example-5g84fkkb57"
)

func rotation(parent string) []diffResource {
	cm := func(name, value, status string) diffResource {
		r := diffResource{Kind: "ConfigMap", Parent: parent, Name: "demo/" + name, Status: status}
		for i, line := range []string{"apiVersion: v1", "kind: ConfigMap", "metadata:", "  namespace: demo", "  name: " + name, "data:", "  version: " + value} {
			row := diffLine{HTML: line, Kind: "del", OldNo: i + 1}
			if status == "added" {
				row.Kind = "add"
				row.NewNo = i + 1
				row.OldNo = 0
			}
			r.Unified = append(r.Unified, row)
		}
		return r
	}
	work := diffResource{Kind: "Deployment", Parent: parent, Name: "demo/web", Status: "changed", Unified: []diffLine{{Hunk: true}}}
	for i, line := range []string{"apiVersion: apps/v1", "kind: Deployment", "metadata:", "  namespace: demo", "  name: web", "spec:", "  template:", "    spec:", "      volumes:", "      - name: config", "        configMap:"} {
		work.Unified = append(work.Unified, diffLine{Kind: "ctx", OldNo: i + 1, NewNo: i + 1, HTML: line})
	}
	work.Unified = append(work.Unified, diffLine{Kind: "del", OldNo: 12, HTML: "          name: " + oldMap}, diffLine{Kind: "add", NewNo: 12, HTML: `          name: <span class="l"><span class="wd">` + newMap + "</span></span>"})
	return []diffResource{cm(oldMap, "before", "removed"), cm(newMap, "after", "added"), work}
}

func TestConfigMapReplacementPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func([]diffResource) []diffResource
		pass bool
	}{
		{"verified", func(r []diffResource) []diffResource { return r }, true},
		{"no workload", func(r []diffResource) []diffResource { return r[:2] }, false},
		{"different owner", func(r []diffResource) []diffResource { r[1].Parent = "Kustomization flux-system/remote"; return r }, false},
		{"different namespace", func(r []diffResource) []diffResource { r[1].Name = "remote/" + newMap; return r }, false},
		{"unverified old hash", func(r []diffResource) []diffResource { r[0].Unified[6].HTML += "x"; return r }, false},
		{"unverified new hash", func(r []diffResource) []diffResource { r[1].Unified[6].HTML += "x"; return r }, false},
		{"ambiguous", func(r []diffResource) []diffResource { return append(r, r[1]) }, false},
		{"missing context", func(r []diffResource) []diffResource { r[2].Unified[4].NewNo = 0; return r }, false},
		{"stale reference", func(r []diffResource) []diffResource { r[2].Unified[13].HTML = "          name: " + oldMap; return r }, false},
		{"another consumer still uses old map", func(r []diffResource) []diffResource {
			other := rotation(r[0].Parent)[2]
			other.Name = "demo/other"
			other.Unified[5].HTML = "  name: other"
			other.Unified[13].HTML = "          name: " + oldMap
			return append(r, other)
		}, false},
		{"unknown workload API", func(r []diffResource) []diffResource { r[2].Unified[1].HTML = "apiVersion: example.com/v1"; return r }, false},
		{"secret", func(r []diffResource) []diffResource { r[0].Kind = "Secret"; return r }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.edit(rotation("Kustomization flux-system/web"))
			if got := len(configMapRotations(r)) == 1; got != tc.pass {
				t.Fatalf("recognized replacement = %v", got)
			}
		})
	}
}

func TestMixedReplacementPlan(t *testing.T) {
	_, repo, _, env := konflateTest(t)
	d := env["diff"].(object)
	resources := rotation("Kustomization flux-system/web")
	d["resources"] = resources
	d["summary"] = object{"removed": 1, "added": 1, "changed": 1}
	state, summary, err := repo.plan(t.Context(), 7, headSHA)
	if err != nil || state != "success" || !strings.Contains(summary, oldMap) || !strings.Contains(summary, newMap) {
		t.Fatalf("%s %v %s", state, err, summary)
	}
	d["resources"] = append(resources, diffResource{Kind: "Secret", Name: "flux-system/registry", Parent: "Kustomization flux-system/credentials", Status: "removed"})
	if _, _, err := repo.plan(t.Context(), 7, headSHA); err != incomplete {
		t.Fatalf("wrong counts: %v", err)
	}
	d["summary"].(object)["removed"] = 2
	state, summary, err = repo.plan(t.Context(), 7, headSHA)
	deletions, replacements, ok := strings.Cut(summary, "## Generated ConfigMap replacements")
	if err != nil || state != "action_required" || !ok || !strings.Contains(deletions, "flux-system/registry") || strings.Contains(deletions, oldMap) || !strings.Contains(replacements, newMap) {
		t.Fatalf("%s %v %s", state, err, summary)
	}
}

func TestUnprunedRemovalWithReplacement(t *testing.T) {
	const owner = "Kustomization flux-system/web"
	_, repo, _, env := konflateTest(t)
	repo.skipUnpruned = true
	d := env["diff"].(object)
	resources := rotation(owner)
	d["resources"] = resources
	d["summary"] = object{"removed": 1, "added": 1, "changed": 1}
	state, summary, err := repo.plan(t.Context(), 7, headSHA)
	if err != nil || state != "success" || strings.Contains(summary, "unmanaged") {
		t.Fatalf("replacement alone: %s %v %s", state, err, summary)
	}

	d["resources"] = append(resources, diffResource{Kind: "Secret", Name: "default/registry", Parent: owner, Status: "removed"})
	d["summary"].(object)["removed"] = 2
	for _, tc := range []struct{ detail, want string }{
		{"1 removed resource under " + owner + ", which does not prune; Flux will leave it running in-cluster, unmanaged", "action_required"},
		{"2 removed resources under " + owner + ", which does not prune; Flux will leave them running in-cluster, unmanaged", "success"},
	} {
		d["warnings"] = []object{{"rule": "not-pruned", "level": "caution", "resource": owner, "detail": tc.detail}}
		state, summary, err = repo.plan(t.Context(), 7, headSHA)
		if err != nil || state != tc.want || !strings.Contains(summary, "default/registry") || !strings.Contains(summary, newMap) || strings.HasPrefix(summary, unmanagedHeading) != (tc.want == "success") {
			t.Fatalf("%s: %s %v %s", tc.detail, state, err, summary)
		}
	}
}
