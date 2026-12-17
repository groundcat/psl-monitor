package web

import (
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"

	"psl-monitor/internal/store"
)

// Size-over-time chart: rendered server-side as inline SVG (the CSP forbids
// inline scripts and the page works without JavaScript).

// chartRanges are the selectable ranges: label, query value, bucket, lookback.
var chartRanges = []struct {
	Key, Label, Period string
	Years              int // 0 = all history
}{
	{"1y", "1Y", "month", 1},
	{"3y", "3Y", "year", 3},
	{"5y", "5Y", "year", 5},
	{"all", "All", "year", 0},
}

// Chart colours. They are emitted as SVG presentation attributes (allowed by
// the CSP, unlike style attributes) so the chart renders correctly even if a
// stale stylesheet is served; style.css uses the same values.
const (
	colTotal   = "#0b57d0"
	colICANN   = "#1e7b34"
	colPrivate = "#c44d00"
	colGrowth  = "#2e9e4f"
	colShrink  = "#c62828"
	colGrid    = "#d8dbde"
	colAxis    = "#8b9096"
	colText    = "#5f6368"
)

type chartSeries struct {
	Color       string
	Name, Class string
	Path        string // polyline points
	Last        int
	Show        bool
}

type chartTick struct {
	X, Y  float64
	Label string
}

type chartPoint struct {
	X, Y                  float64
	Label                 string
	Total, ICANN, Private int
	Split                 bool
	Commits               int
	Delta                 int
	BX, BY, BW, BH        float64 // change bar
}

type sizeChart struct {
	Col     map[string]string
	Admin   bool
	Range   string
	Ranges  []chartRangeLink
	W, H    int
	PL, PR  int // padding left / right
	PT, PB  int // padding top / bottom
	PlotW   int
	PlotH   int
	Series  []chartSeries
	YTicks  []chartTick
	XTicks  []chartTick
	Points  []chartPoint
	Empty   bool
	First   chartPoint
	Last    chartPoint
	Change  int
	Pct     string
	Period  string
	SplitAt string // label of the first bucket with sections, if inside the range
	// change panel
	DTop, DH    int
	DZero, DMax float64
	DLabel      string
	Total       int // full SVG height
}

type chartRangeLink struct {
	Key, Label string
	On         bool
}

func buildSizeChart(st *store.Store, rangeKey string, now time.Time) sizeChart {
	// card-sized: rendered near 1:1 in a ~330-450 px wide grid card, so
	// 11-unit text stays ~11 px on screen
	c := sizeChart{W: 340, H: 200, PL: 44, PR: 8, PT: 10, PB: 26}
	c.PlotW, c.PlotH = c.W-c.PL-c.PR, c.H-c.PT-c.PB
	c.Col = map[string]string{"total": colTotal, "growth": colGrowth, "shrink": colShrink, "grid": colGrid, "axis": colAxis, "text": colText}
	sel := chartRanges[0]
	for _, r := range chartRanges {
		if r.Key == rangeKey {
			sel = r
		}
	}
	c.Range, c.Period = sel.Key, sel.Period
	for _, r := range chartRanges {
		c.Ranges = append(c.Ranges, chartRangeLink{r.Key, r.Label, r.Key == sel.Key})
	}
	var since time.Time
	if sel.Years > 0 {
		// N buckets including the current one: 12 months for 1Y, N years for NY
		if sel.Period == "month" {
			since = now.AddDate(0, -12*sel.Years+1, 0)
		} else {
			since = now.AddDate(-sel.Years+1, 0, 0)
		}
	}
	pts := st.SizeSeries(sel.Period, since, now)
	if len(pts) == 0 {
		c.Empty = true
		return c
	}
	maxV := 0
	for _, p := range pts {
		maxV = max(maxV, p.Total)
	}
	step := niceStep(float64(maxV) / 4)
	hi := math.Ceil(float64(maxV)/step) * step
	if hi <= 0 {
		hi = step
	}
	y := func(v int) float64 { return float64(c.PT) + float64(c.PlotH)*(1-float64(v)/hi) }
	// bucket centres; bars use the bucket width
	bw := float64(c.PlotW) / float64(len(pts))
	x := func(i int) float64 { return float64(c.PL) + bw*(float64(i)+0.5) }
	for v := 0.0; v <= hi+step/2; v += step {
		c.YTicks = append(c.YTicks, chartTick{X: float64(c.PL), Y: y(int(v)), Label: thousands(int(v))})
	}
	// at most ~6 x labels at this width
	every := max(1, (len(pts)+4)/5)
	var total, icann, priv []string
	for i, p := range pts {
		cp := chartPoint{X: x(i), Y: y(p.Total), Label: p.Period, Total: p.Total, ICANN: p.ICANN, Private: p.Private, Split: p.ICANN >= 0, Commits: p.Commits}
		if i > 0 {
			cp.Delta = p.Total - pts[i-1].Total
		} else if prev := st.SizeBefore(pts[0].Period, sel.Period); prev > 0 {
			cp.Delta = p.Total - prev
		}
		c.Points = append(c.Points, cp)
		total = append(total, fmt.Sprintf("%.1f,%.1f", cp.X, cp.Y))
		if p.ICANN >= 0 {
			if c.SplitAt == "" && i > 0 && pts[i-1].ICANN < 0 {
				c.SplitAt = p.Period
			}
			icann = append(icann, fmt.Sprintf("%.1f,%.1f", cp.X, y(p.ICANN)))
			priv = append(priv, fmt.Sprintf("%.1f,%.1f", cp.X, y(p.Private)))
		}
		if (len(pts)-1-i)%every == 0 {
			lb := p.Period
			if sel.Period == "month" {
				if t, err := time.Parse("2006-01", p.Period); err == nil {
					lb = t.Format("Jan")
					if t.Month() == time.January || i == len(pts)-1-((len(pts)-1)/every)*every {
						lb = t.Format("Jan 06")
					}
				}
			}
			c.XTicks = append(c.XTicks, chartTick{X: cp.X, Y: float64(c.PT + c.PlotH), Label: lb})
		}
	}
	last := pts[len(pts)-1]
	c.Series = []chartSeries{
		{Color: colTotal, Name: "Total", Class: "s-total", Path: strings.Join(total, " "), Last: last.Total, Show: true},
		{Color: colICANN, Name: "ICANN", Class: "s-icann", Path: strings.Join(icann, " "), Last: last.ICANN, Show: len(icann) > 0},
		{Color: colPrivate, Name: "Private", Class: "s-private", Path: strings.Join(priv, " "), Last: last.Private, Show: len(priv) > 0},
	}
	// net change per bucket (second panel)
	maxD := 1
	for _, p := range c.Points {
		maxD = max(maxD, abs(p.Delta))
	}
	dstep := niceStep(float64(maxD) / 2)
	c.DMax = math.Ceil(float64(maxD)/dstep) * dstep
	c.DTop, c.DH = c.H+14, 56
	zero := float64(c.DTop) + float64(c.DH)/2
	c.DZero = zero
	for i := range c.Points {
		p := &c.Points[i]
		h := float64(c.DH) / 2 * float64(abs(p.Delta)) / c.DMax
		p.BX, p.BW, p.BH = p.X-bw*0.35, bw*0.7, h
		p.BY = zero - h
		if p.Delta < 0 {
			p.BY = zero
		}
	}
	c.DLabel = thousands(int(c.DMax))
	c.Total = c.DTop + c.DH + 4
	c.First, c.Last = c.Points[0], c.Points[len(c.Points)-1]
	c.Change = c.Last.Total - c.First.Total + c.First.Delta
	if base := c.First.Total - c.First.Delta; base > 0 {
		c.Pct = strconv.FormatFloat(100*float64(c.Change)/float64(base), 'f', 1, 64)
	}
	return c
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func niceStep(raw float64) float64 {
	if raw <= 0 {
		return 1
	}
	mag := math.Pow(10, math.Floor(math.Log10(raw)))
	for _, f := range []float64{1, 2, 2.5, 5, 10} {
		if raw <= f*mag {
			return f * mag
		}
	}
	return 10 * mag
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func signed(n int) string {
	if n > 0 {
		return "+" + thousands(n)
	}
	return thousands(n)
}

// svgNum formats a coordinate for SVG attributes.
func svgNum(f float64) template.HTMLAttr {
	return template.HTMLAttr(strconv.FormatFloat(f, 'f', 1, 64))
}
