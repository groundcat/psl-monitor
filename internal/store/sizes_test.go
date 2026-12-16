package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSizeSeries(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	d := func(y, m, day int) time.Time { return time.Date(y, time.Month(m), day, 12, 0, 0, 0, time.UTC) }
	w, _ := st.NewHistoryWriter(ctx)
	sizes := map[string]CommitSize{}
	for i, c := range []struct {
		t                 time.Time
		total, icann, prv int
	}{
		{d(2011, 5, 1), 4000, -1, -1},
		{d(2012, 3, 6), 6000, 5600, 400},
		{d(2026, 1, 10), 10100, 6930, 3170},
		{d(2026, 1, 20), 10119, 6930, 3189}, // last commit of the month wins
		{d(2026, 3, 2), 10156, 6934, 3222},
	} {
		h := string(rune('a' + i))
		w.Add(ctx, PSLCommit{Hash: h, TS: c.t}, nil)
		sizes[h] = CommitSize{c.total, c.icann, c.prv}
	}
	w.Close()
	if err := st.SaveSizes(ctx, sizes); err != nil {
		t.Fatal(err)
	}
	m := st.SizeSeries("month", d(2026, 1, 1), d(2026, 4, 15))
	got := []int{}
	for _, p := range m {
		got = append(got, p.Total)
	}
	// Feb has no change and carries January's size forward
	if len(m) != 4 || m[0].Period != "2026-01" || m[0].Commits != 2 || got[0] != 10119 || got[1] != 10119 || got[2] != 10156 || got[3] != 10156 || m[1].Commits != 0 {
		t.Fatalf("month: %+v", m)
	}
	y := st.SizeSeries("year", time.Time{}, d(2026, 4, 15))
	if len(y) != 16 || y[0].Period != "2011" || y[0].ICANN != -1 || y[1].ICANN != 5600 || y[14].Total != 6000 || y[15].Total != 10156 {
		t.Fatalf("year: %d %+v", len(y), y)
	}
	if n := st.SizeBefore("2026", "year"); n != 6000 {
		t.Fatalf("SizeBefore: %d", n)
	}
}
