package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestStartupRefresh(t *testing.T) {
	calls := map[string]int{}
	var source = "org/demo"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/meta", func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "" {
			t.Error("sent push token to metadata endpoint")
		}
		fmt.Fprintf(w, `{"forge":"github","repo":"%s"}`, source)
	})
	mux.HandleFunc("POST /api/prs/{number}/refresh", func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer test-push" {
			t.Error("missing push authorization")
		}
		n := req.PathValue("number")
		calls[n]++
		if n == "2" && calls[n] == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	r := &repository{owner: "org", name: "demo", konflate: ts.URL}
	var startup startupRefresh
	list := func() []reviewPR {
		prs := make([]reviewPR, 6)
		for i := range prs {
			prs[i] = reviewPR{Open: true, Number: i + 1, HeadSHA: headSHA, Status: "ready"}
		}
		prs[1].Status = "error"
		prs[2].Open = false
		prs[3].Fork = true
		prs[4].Hidden = true
		prs[5].HeadSHA = "invalid"
		return prs
	}
	queue := func(ps []reviewPR) {
		t.Helper()
		if err := startup.queue(t.Context(), r, ps); err != nil {
			t.Fatal(err)
		}
	}
	queue(list())
	r.pushToken = "test-push"
	source = "another/repository"
	if err := startup.queue(t.Context(), r, list()); err != stale || len(calls) != 0 {
		t.Fatal(err, calls)
	}
	source = "org/demo"
	ps := list()
	queue(ps)
	if ps[0].Status != "pending" || ps[1].Status != "pending" || !reflect.DeepEqual(calls, map[string]int{"1": 1, "2": 1}) {
		t.Fatal(ps, calls)
	}
	queue(list())
	for i := 0; i < 3; i++ {
		ps = list()
		ps[0].UpdatedAt = fmt.Sprint(i)
		ps[2].Open = true
		queue(ps)
	}
	if !reflect.DeepEqual(calls, map[string]int{"1": 1, "2": 2}) {
		t.Fatal(calls)
	}
	startup = startupRefresh{}
	queue(list())
	if !reflect.DeepEqual(calls, map[string]int{"1": 2, "2": 3}) {
		t.Fatal(calls)
	}
}
