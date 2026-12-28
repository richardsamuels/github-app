package main

import (
	"html"
	"regexp"
	"strings"

	"sigs.k8s.io/kustomize/api/hasher"
	"sigs.k8s.io/kustomize/kyaml/yaml"
)

type diffResource struct {
	Parent, Kind, Name, Status string
	Unified                    []diffLine
}

type diffLine struct {
	Hunk         bool
	Kind, HTML   string
	OldNo, NewNo int
}

type resourceID struct{ parent, kind, name string }

var (
	highlight = regexp.MustCompile(`<span class="[a-zA-Z0-9 -]+">|</span>`)
	generated = regexp.MustCompile(`^([a-z0-9.-]+)/([a-z0-9.-]+)-([a-z0-9]{10})$`)
	owner     = regexp.MustCompile(`^Kustomization [a-z0-9.-]+/[a-z0-9.-]+$`)
)

// Konflate includes folded context in the unified rows. Rebuild each side
// only when line numbers are contiguous and the rendered identity matches.
func (r diffResource) document(old bool) *yaml.RNode {
	var doc strings.Builder
	line := 0
	for _, row := range r.Unified {
		if row.Hunk {
			continue
		}
		if row.Kind != "ctx" && row.Kind != "add" && row.Kind != "del" {
			return nil
		}
		if old && row.Kind == "add" || !old && row.Kind == "del" {
			continue
		}
		n := row.NewNo
		if old {
			n = row.OldNo
		}
		line++
		if n != line {
			return nil
		}
		text := highlight.ReplaceAllString(row.HTML, "")
		if strings.ContainsAny(text, "<>") {
			return nil
		}
		text = html.UnescapeString(text)
		if strings.ContainsAny(text, "\r\n") {
			return nil
		}
		doc.WriteString(text)
		doc.WriteByte('\n')
	}
	obj, err := yaml.Parse(doc.String())
	if err != nil || obj == nil || obj.GetKind() != r.Kind || obj.GetNamespace()+"/"+obj.GetName() != r.Name {
		return nil
	}
	return obj
}

func (r diffResource) matchesHash(base, suffix string) bool {
	cm := r.document(r.Status == "removed")
	if cm == nil || cm.GetApiVersion() != "v1" || cm.SetName(base) != nil {
		return false
	}
	hash, err := new(hasher.Hasher).Hash(cm)
	return err == nil && hash == suffix
}

func volumeRefs(obj *yaml.RNode) (map[string]string, bool) {
	if obj == nil {
		return nil, false
	}
	path := []string{"spec", "template", "spec", "volumes"}
	version := "apps/v1"
	if obj.GetKind() == "CronJob" || obj.GetKind() == "Job" {
		version = "batch/v1"
	}
	if obj.GetApiVersion() != version {
		return nil, false
	}
	if obj.GetKind() == "CronJob" {
		path = append([]string{"spec", "jobTemplate"}, path...)
	}
	refs := map[string]string{}
	node, err := obj.Pipe(yaml.Lookup(path...))
	if err != nil || node == nil {
		return refs, err == nil
	}
	volumes, err := node.Elements()
	if err != nil {
		return nil, false
	}
	for _, v := range volumes {
		name, err := v.GetFieldValue("name")
		key, _ := name.(string)
		if _, dup := refs[key]; dup || key == "" || err != nil {
			return nil, false
		}
		ref, _ := v.GetFieldValue("configMap.name")
		refs[key], _ = ref.(string)
	}
	return refs, true
}

type volumeChange struct{ before, after map[string]string }

// Parse each workload once even when several ConfigMaps rotate together.
func workloadChanges(resources []diffResource, parent, ns string) []volumeChange {
	var changes []volumeChange
	for _, r := range resources {
		if r.Parent != parent || !strings.HasPrefix(r.Name, ns+"/") {
			continue
		}
		switch r.Kind {
		case "Deployment", "DaemonSet", "StatefulSet", "CronJob", "Job":
		default:
			continue
		}
		before, after := map[string]string{}, map[string]string{}
		var ok bool
		if r.Status != "added" {
			before, ok = volumeRefs(r.document(true))
			if !ok {
				return nil
			}
		}
		if r.Status != "removed" {
			after, ok = volumeRefs(r.document(false))
			if !ok {
				return nil
			}
		}
		changes = append(changes, volumeChange{before, after})
	}
	return changes
}

func referencesSwitched(changes []volumeChange, old, next string) bool {
	found := false
	for _, change := range changes {
		before, after := change.before, change.after
		for volume, ref := range before {
			if ref == old {
				if after[volume] != next {
					return false
				}
				found = true
			}
		}
		for _, ref := range after {
			if ref == old {
				return false
			}
		}
	}
	return found
}

func configMapRotations(resources []diffResource) map[resourceID]string {
	groups := map[resourceID][]diffResource{}
	for _, r := range resources {
		if r.Kind != "ConfigMap" || !owner.MatchString(r.Parent) {
			continue
		}
		if parts := generated.FindStringSubmatch(r.Name); parts != nil {
			key := resourceID{r.Parent, r.Kind, parts[1] + "/" + parts[2]}
			groups[key] = append(groups[key], r)
		}
	}
	matches := map[resourceID]string{}
	type scope struct{ parent, namespace string }
	workloads := map[scope][]volumeChange{}
	for key, pair := range groups {
		if len(pair) != 2 {
			continue
		}
		old, next := pair[0], pair[1]
		if old.Status == "added" {
			old, next = next, old
		}
		if old.Status != "removed" || next.Status != "added" || old.Name == next.Name {
			continue
		}
		ns, base, _ := strings.Cut(key.name, "/")
		if !old.matchesHash(base, old.Name[len(key.name)+1:]) || !next.matchesHash(base, next.Name[len(key.name)+1:]) {
			continue
		}
		k := scope{key.parent, ns}
		if _, seen := workloads[k]; !seen {
			workloads[k] = workloadChanges(resources, key.parent, ns)
		}
		if referencesSwitched(workloads[k], strings.TrimPrefix(old.Name, ns+"/"), strings.TrimPrefix(next.Name, ns+"/")) {
			matches[resourceID{key.parent, key.kind, old.Name}] = next.Name
		}
	}
	return matches
}
