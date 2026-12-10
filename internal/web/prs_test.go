package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"psl-monitor/internal/store"
)

func TestPRMarkdown(t *testing.T) {
	var grids []prGrid
	for i := 0; i < 60; i++ {
		g := prGrid{Rule: store.PRRule{Rule: fmt.Sprintf("r%d.example.com", i), Change: "added", Section: "private"}}
		for j := 0; j < 50; j++ {
			g.Matches = append(g.Matches, store.Match{Number: j + 1, IsPR: true, Title: "Ping @everyone | " + strings.Repeat("x", 200), State: "merged", Author: "@bob", Date: time.Now(), Relation: []string{"added a|b"}})
		}
		grids = append(grids, g)
	}
	md, cut := prMarkdown(prDetailData{Grids: grids}, []store.PRRule{{Rule: "extra.example.com"}})
	if !cut || len(md) > maxComment {
		t.Fatalf("cut=%v len=%d", cut, len(md))
	}
	if strings.Contains(md, "@everyone") || strings.Contains(md, "@bob") || strings.Contains(md, "Ping @\u200beveryone | ") {
		t.Fatal("mentions or pipes not escaped")
	}
	if !strings.Contains(md, "omitted to fit") {
		t.Fatal("no truncation note")
	}
	md, cut = prMarkdown(prDetailData{Grids: grids[:1]}, nil)
	if cut || !strings.Contains(md, "#### `r0.example.com` (added, private)") || !strings.Contains(md, "| #1 |") {
		t.Fatalf("%v\n%s", cut, md[:300])
	}
}
