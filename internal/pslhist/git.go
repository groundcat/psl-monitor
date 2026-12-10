// Package pslhist derives per-rule pull-request history from the official
// PSL git repository and GitHub.
//
// Git does the heavy lifting: a bare clone is fetched incrementally, and a
// single `git log --first-parent -U0` pass over the list file yields every
// line that each main-branch commit added or removed. Merge commits on main
// are squash or merge commits of pull requests, so the PR number comes from
// the commit subject ("... (#1234)" or "Merge pull request #1234 ...").
// Older history (Mozilla CVS/hg, Bugzilla) carries "Bug NNN" references.
// Pull-request metadata (request date, labels, merger) comes from GitHub and
// is cached in the database; only PRs updated since the last sync are fetched.
package pslhist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultRepoURL is the official PSL repository.
const DefaultRepoURL = "https://github.com/publicsuffix/list.git"

// listPaths are the names the list file has had over time (the repository
// history starts in Mozilla's tree).
var listPaths = []string{"public_suffix_list.dat", "effective_tld_names.dat", "netwerk/dns/src/effective_tld_names.dat"}

// Repo is a bare mirror of the PSL repository's main branch.
type Repo struct {
	Dir    string // bare repository directory
	URL    string
	Branch string
}

// git runs a git command in the repository and returns stdout.
func (r *Repo) git(ctx context.Context, args ...string) ([]byte, error) {
	cmd := r.cmd(ctx, args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (r *Repo) cmd(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir", r.Dir}, args...)...)
	// never prompt, never read user/system config that could change output
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C")
	return cmd
}

func (r *Repo) branch() string {
	if r.Branch == "" {
		return "main"
	}
	return r.Branch
}

// Sync clones the repository on first use and fetches the branch otherwise.
// It returns the commit hash of the branch head.
func (r *Repo) Sync(ctx context.Context) (string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", errors.New("git executable not found (install git to use PR history)")
	}
	ref := "refs/heads/" + r.branch()
	if _, err := os.Stat(filepath.Join(r.Dir, "HEAD")); err != nil {
		if err := os.MkdirAll(filepath.Dir(r.Dir), 0o755); err != nil {
			return "", err
		}
		cmd := exec.CommandContext(ctx, "git", "clone", "--quiet", "--bare", "--single-branch", "--branch", r.branch(), r.URL, r.Dir)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			os.RemoveAll(r.Dir)
			return "", fmt.Errorf("git clone: %v: %s", err, strings.TrimSpace(string(out)))
		}
	} else if _, err := r.git(ctx, "fetch", "--quiet", "--prune", r.URL, "+"+ref+":"+ref); err != nil {
		return "", err
	}
	out, err := r.git(ctx, "rev-parse", ref)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// FetchPRs fetches the head commits of many pull requests in one git fetch
// and returns number -> commit hash. Unknown PRs are skipped.
func (r *Repo) FetchPRs(ctx context.Context, numbers []int) (map[int]string, error) {
	out := map[int]string{}
	for start := 0; start < len(numbers); start += 200 {
		chunk := numbers[start:min(start+200, len(numbers))]
		args := []string{"fetch", "--quiet", "--no-tags", "--no-write-fetch-head", r.URL}
		for _, n := range chunk {
			args = append(args, fmt.Sprintf("+refs/pull/%d/head:refs/remotes/pull/%d/head", n, n))
		}
		if _, err := r.git(ctx, args...); err != nil {
			// one missing ref fails the batch; fall back to one fetch per PR
			for _, n := range chunk {
				if h, err := r.FetchPR(ctx, n); err == nil {
					out[n] = h
				}
			}
			continue
		}
		for _, n := range chunk {
			if h, err := r.git(ctx, "rev-parse", "--verify", "--quiet", fmt.Sprintf("refs/remotes/pull/%d/head", n)); err == nil {
				out[n] = strings.TrimSpace(string(h))
			}
		}
	}
	return out, ctx.Err()
}

// PruneRefs deletes fetched refs of pull requests not in keep.
func (r *Repo) PruneRefs(ctx context.Context, keep map[int]string) {
	out, err := r.git(ctx, "for-each-ref", "--format=%(refname)", "refs/remotes/pull/")
	if err != nil {
		return
	}
	for _, ref := range strings.Fields(string(out)) {
		var n int
		if _, err := fmt.Sscanf(ref, "refs/remotes/pull/%d/head", &n); err == nil {
			if _, ok := keep[n]; !ok {
				r.git(ctx, "update-ref", "-d", ref)
			}
		}
	}
}

// FetchPR fetches a pull request's head commit (refs/pull/N/head) into the
// mirror and returns its hash, so the PR's version of the list can be read.
func (r *Repo) FetchPR(ctx context.Context, number int) (string, error) {
	ref := fmt.Sprintf("refs/pull/%d/head", number)
	if _, err := r.git(ctx, "fetch", "--quiet", "--no-tags", r.URL, "+"+ref+":refs/remotes/"+ref[5:]); err != nil {
		return "", err
	}
	out, err := r.git(ctx, "rev-parse", "refs/remotes/"+ref[5:])
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// MergeBase returns the merge base of two commits.
func (r *Repo) MergeBase(ctx context.Context, a, b string) (string, error) {
	out, err := r.git(ctx, "merge-base", a, b)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ListAt returns the list file content at a commit.
func (r *Repo) ListAt(ctx context.Context, commit string) ([]byte, error) {
	return r.git(ctx, "show", commit+":public_suffix_list.dat")
}

// Commit is a main-branch commit that changed the list.
type Commit struct {
	Hash    string
	Time    time.Time
	Author  string
	Subject string
	PR      int // pull request number from the subject (0 = none)
	Bug     int // Mozilla Bugzilla bug from the subject (0 = none)
}

// Change kinds, from the net effect of one commit on one rule.
const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeMoved   = "moved" // removed and re-added in the same commit (re-sorting, comment edits)
)

// RuleChange is one rule's net change in a commit.
type RuleChange struct {
	Rule   string // lower-case rule as written (e.g. "*.foo.example", "!bar.example")
	Change string
}

var (
	rePRSquash = regexp.MustCompile(`\(#(\d+)\)\s*$`)
	rePRMerge  = regexp.MustCompile(`^Merge pull request #(\d+)\b`)
	reBug      = regexp.MustCompile(`(?i)\bbug\s*#?\s*(\d{4,7})\b`)
)

// ParseRefs extracts the PR / Bugzilla bug number from a commit subject.
func ParseRefs(subject string) (pr, bug int) {
	if m := rePRSquash.FindStringSubmatch(subject); m != nil {
		pr, _ = strconv.Atoi(m[1])
	} else if m := rePRMerge.FindStringSubmatch(subject); m != nil {
		pr, _ = strconv.Atoi(m[1])
	}
	if m := reBug.FindStringSubmatch(subject); m != nil {
		bug, _ = strconv.Atoi(m[1])
	}
	return pr, bug
}

const commitMarker = "\x1ePSLHIST "

// History walks the branch's first-parent history (oldest first) and calls
// fn once per commit that changed at least one rule line, with the net change
// per rule. If since is set, only commits after it are walked.
func (r *Repo) History(ctx context.Context, since, until string, fn func(*Commit, []RuleChange) error) (int, error) {
	rng := until
	if since != "" {
		rng = since + ".." + until
	}
	args := []string{"log", "--first-parent", "--reverse", "--diff-merges=first-parent", "--no-renames", "--no-color",
		"-U0", "--format=" + commitMarker + "%H %ct%x09%an%x09%s", rng, "--"}
	cmd := r.cmd(ctx, append(args, listPaths...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	n, perr := ParseHistory(out, fn)
	io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil && perr == nil {
		return n, fmt.Errorf("git log: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return n, perr
}

// ParseHistory reads `git log -U0` output in the format used by History.
func ParseHistory(rd io.Reader, fn func(*Commit, []RuleChange) error) (int, error) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	var cur *Commit
	var order []string
	net := map[string]*[2]int{} // rule -> [adds, removes]
	n := 0
	flush := func() error {
		if cur == nil || len(order) == 0 {
			return nil
		}
		ch := make([]RuleChange, 0, len(order))
		for _, rule := range order {
			c := net[rule]
			kind := ChangeMoved
			switch {
			case c[0] > c[1]:
				kind = ChangeAdded
			case c[1] > c[0]:
				kind = ChangeRemoved
			}
			ch = append(ch, RuleChange{Rule: rule, Change: kind})
		}
		order, net = order[:0], map[string]*[2]int{}
		n++
		return fn(cur, ch)
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, commitMarker) {
			if err := flush(); err != nil {
				return n, err
			}
			hash, rest, _ := strings.Cut(line[len(commitMarker):], " ")
			ts, rest, _ := strings.Cut(rest, "\t")
			author, subject, _ := strings.Cut(rest, "\t")
			sec, _ := strconv.ParseInt(ts, 10, 64)
			cur = &Commit{Hash: hash, Time: time.Unix(sec, 0).UTC(), Author: author, Subject: subject}
			cur.PR, cur.Bug = ParseRefs(subject)
			continue
		}
		if cur == nil || len(line) < 2 || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}
		idx := 0
		switch line[0] {
		case '+':
		case '-':
			idx = 1
		default:
			continue
		}
		rule := RuleOf(line[1:])
		if rule == "" {
			continue
		}
		c, ok := net[rule]
		if !ok {
			c = &[2]int{}
			net[rule] = c
			order = append(order, rule)
		}
		c[idx]++
	}
	if err := sc.Err(); err != nil {
		return n, err
	}
	return n, flush()
}

// RuleOf returns the rule written on a list line ("" for comments/blank).
func RuleOf(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "//") {
		return ""
	}
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		line = line[:i]
	}
	return strings.ToLower(line)
}
