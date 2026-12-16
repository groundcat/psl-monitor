package pslhist

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Size is the number of entries (rules; not comments or blank lines) in the
// list at one commit. ICANN and Private are zero before the list was split
// into sections (2012-03-06, Mozilla bug 712640).
type Size struct {
	Total, ICANN, Private int
	Split                 bool // file has ICANN/PRIVATE section markers
}

// CountEntries counts the distinct rules in a list file. With section
// markers, only rules inside a section count (as in psl.Parse); older files
// without markers count every rule line.
func CountEntries(data []byte) Size {
	text := string(data)
	split := strings.Contains(text, "===BEGIN ICANN DOMAINS===")
	seen := make(map[string]bool, 16384)
	var s Size
	s.Split = split
	section := ""
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") {
			switch {
			case strings.Contains(t, "===BEGIN ICANN DOMAINS==="):
				section = "icann"
			case strings.Contains(t, "===BEGIN PRIVATE DOMAINS==="):
				section = "private"
			case strings.Contains(t, "===END ICANN DOMAINS==="), strings.Contains(t, "===END PRIVATE DOMAINS==="):
				section = ""
			}
			continue
		}
		rule := RuleOf(t)
		if rule == "" || (split && section == "") {
			continue
		}
		key := section + "|" + rule
		if seen[key] {
			continue
		}
		seen[key] = true
		s.Total++
		switch section {
		case "icann":
			s.ICANN++
		case "private":
			s.Private++
		}
	}
	return s
}

// Sizes reads the list file at each commit and returns commit -> size.
// Paths come from one `git log --name-only` pass (the file was renamed in
// 2010); the blobs are streamed through a single `git cat-file --batch`.
// Commits where the list file does not exist are omitted.
func (r *Repo) Sizes(ctx context.Context, commits []string) (map[string]Size, error) {
	out := map[string]Size{}
	if len(commits) == 0 {
		return out, nil
	}
	want := make(map[string]bool, len(commits))
	for _, c := range commits {
		want[c] = true
	}
	// commit -> path of the list file as changed by that commit
	args := append([]string{"log", "--first-parent", "--diff-merges=first-parent", "--no-renames", "--name-only", "--format=" + commitMarker + "%H", r.branch(), "--"}, listPaths...)
	logOut, err := r.git(ctx, args...)
	if err != nil {
		return nil, err
	}
	type req struct{ commit, path string }
	var reqs []req
	cur := ""
	for _, line := range strings.Split(string(logOut), "\n") {
		switch {
		case strings.HasPrefix(line, commitMarker):
			cur = strings.TrimSpace(line[len(commitMarker):])
		case line != "" && cur != "" && want[cur]:
			// the 2010 move lists both names; the old one is deleted, so
			// keep going until a path that exists at this commit
			reqs = append(reqs, req{cur, line})
		}
	}
	cmd := r.cmd(ctx, "cat-file", "--batch", "--buffer")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		w := bufio.NewWriter(stdin)
		for _, q := range reqs {
			fmt.Fprintf(w, "%s:%s\n", q.commit, q.path)
		}
		w.Flush()
		stdin.Close()
	}()
	// drain git quickly (counting while reading stalls the pipe), then
	// count the blobs in parallel
	rd := bufio.NewReaderSize(stdout, 1<<20)
	blobs := make([][]byte, len(reqs))
	var perr error
	for i := range reqs {
		data, ok, err := readBatchEntry(rd)
		if err != nil {
			perr = err
			break
		}
		if ok {
			blobs[i] = data
		}
	}
	io.Copy(io.Discard, stdout)
	if err := cmd.Wait(); err != nil && perr == nil && ctx.Err() == nil {
		perr = fmt.Errorf("git cat-file: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	sizes := make([]Size, len(reqs))
	var wg sync.WaitGroup
	next := atomic.Int64{}
	for w := 0; w < max(1, runtime.GOMAXPROCS(0)-1); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(blobs) || ctx.Err() != nil {
					return
				}
				if blobs[i] != nil {
					sizes[i] = CountEntries(blobs[i])
				}
			}
		}()
	}
	wg.Wait()
	for i, q := range reqs {
		if blobs[i] != nil {
			if _, dup := out[q.commit]; !dup {
				out[q.commit] = sizes[i]
			}
		}
	}
	return out, perr
}

// readBatchEntry reads one `git cat-file --batch` response.
func readBatchEntry(rd *bufio.Reader) (data []byte, ok bool, err error) {
	hdr, err := rd.ReadString('\n')
	if err != nil {
		return nil, false, err
	}
	f := strings.Fields(hdr)
	if len(f) == 2 && f[1] == "missing" || len(f) >= 2 && f[1] == "ambiguous" {
		return nil, false, nil
	}
	if len(f) != 3 {
		return nil, false, fmt.Errorf("git cat-file: unexpected header %q", strings.TrimSpace(hdr))
	}
	n, err := strconv.Atoi(f[2])
	if err != nil {
		return nil, false, err
	}
	buf := make([]byte, n+1) // content + trailing newline
	if _, err := io.ReadFull(rd, buf); err != nil {
		return nil, false, err
	}
	return buf[:n], f[1] == "blob", nil
}
