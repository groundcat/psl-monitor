package web

import (
	"context"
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

func TestSizeChartShrinkBar(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/c.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	w, _ := st.NewHistoryWriter(ctx)
	now := time.Now().UTC()
	w.Add(ctx, store.PSLCommit{Hash: "a", TS: now.AddDate(-2, 0, 0)}, nil)
	w.Add(ctx, store.PSLCommit{Hash: "b", TS: now.AddDate(-1, 0, 0)}, nil)
	w.Add(ctx, store.PSLCommit{Hash: "c", TS: now}, nil)
	w.Close()
	st.SaveSizes(ctx, map[string]store.CommitSize{"a": {Total: 9000, ICANN: 7000, Private: 2000}, "b": {Total: 8800, ICANN: 6700, Private: 2100}, "c": {Total: 9500, ICANN: 7000, Private: 2500}})
	c := buildSizeChart(st, "3y", now)
	if len(c.Points) != 3 || c.Points[1].Delta != -200 || c.Points[1].BY != c.DZero || c.Points[2].Delta != 700 {
		t.Fatalf("%+v", c.Points)
	}
	if c.W > 400 || len(c.XTicks) > 6 {
		t.Fatalf("chart not card-sized: W=%d ticks=%d", c.W, len(c.XTicks))
	}
}
