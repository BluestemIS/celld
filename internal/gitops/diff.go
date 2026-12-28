package gitops

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A diff that leads to a signature is read here, by the Steward and by the reviewer in the same way. Only the form that
// BuildUnifiedDiff makes is taken: "--- a/PATH", "+++ b/PATH" and hunks, for files that are there already. Git reads much
// more than that (other prefixes, quoted names, renames, modes, binary patches, text in between), and whatever one side
// reads and the other does not is a way past a check. So every line has to have its place, or the diff is refused.

type fileDiff struct {
	path  string
	hunks []hunkDiff
}

type hunkDiff struct {
	oldAt, oldN, newAt, newN int
	lines                    []string // with '-', '+' or ' ' in front, and with their end of line if they have one
}

var (
	hunk     = regexp.MustCompile(`^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@`)
	diffPath = regexp.MustCompile(`^[A-Za-z0-9._/@+=,:-]+$`)
)

const noNewline = "\\ No newline at end of file"

// parseDiff also gives the diff without the titles behind @@. Git does not read them, but a model would.
func parseDiff(diff string) (files []fileDiff, bare string, err error) {
	body, ended := strings.CutSuffix(diff, "\n")
	if !ended {
		return nil, "", errors.New("diff contains no complete lines")
	}
	lines := strings.Split(body, "\n")
	seen := map[string]bool{}
	for i := 0; i < len(lines); {
		p, err := headerPath(lines, i)
		if err != nil {
			return nil, "", err
		}
		if seen[p] {
			return nil, "", fmt.Errorf("%s is twice in the diff", p)
		}
		seen[p] = true
		f := fileDiff{path: p}
		for i += 2; i < len(lines); {
			m := hunk.FindStringSubmatch(lines[i])
			if m == nil {
				break
			}
			lines[i] = m[0]
			h := hunkDiff{oldAt: number(m[1]), oldN: number(m[2]), newAt: number(m[3]), newN: number(m[4])}
			if i, err = h.read(lines, i+1); err != nil {
				return nil, "", fmt.Errorf("%s: %w", p, err)
			}
			f.hunks = append(f.hunks, h)
		}
		if len(f.hunks) == 0 {
			return nil, "", fmt.Errorf("%s has no hunk", p)
		}
		files = append(files, f)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files, strings.Join(lines, "\n") + "\n", nil
}

// headerPath gives the file that the two header lines at i name.
func headerPath(lines []string, i int) (string, error) {
	p, ok := strings.CutPrefix(lines[i], "--- a/")
	if !ok || i+1 >= len(lines) || lines[i+1] != "+++ b/"+p {
		return "", fmt.Errorf("line %d of the diff is not the header of one file, with a/ and b/", i+1)
	}
	if !diffPath.MatchString(p) || path.Clean(p) != p || p[0] == '/' || p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("invalid diff path %q", p)
	}
	return p, nil
}

// read takes the lines of a hunk from i on, and gives the first line after it.
func (h *hunkDiff) read(lines []string, i int) (int, error) {
	before, after := h.oldN, h.newN // lines that the hunk still has
	if before+after == 0 {
		return i, errors.New("empty hunk")
	}
	for before > 0 || after > 0 {
		if i >= len(lines) || lines[i] == "" {
			return i, errors.New("a hunk is cut off")
		}
		l, op := lines[i], lines[i][0]
		switch op {
		case '-':
			before--
		case '+':
			after--
		case ' ':
			before, after = before-1, after-1
		default:
			return i, errors.New("a hunk has a line that is no change")
		}
		if before < 0 || after < 0 {
			return i, errors.New("a hunk has more lines than it says")
		}
		if i++; i < len(lines) && lines[i] == noNewline {
			if op != '+' && before > 0 || op != '-' && after > 0 {
				return i, errors.New("a line without an end is not the last one")
			}
			i++
		} else {
			l += "\n"
		}
		h.lines = append(h.lines, l)
	}
	return i, nil
}

// number reads a number in the head of a hunk. A length that is left out is 1.
func number(s string) int {
	if s == "" {
		return 1
	}
	n, _ := strconv.Atoi(s) // at most nine digits
	return n
}

// apply gives the content after the change. The diff has to fit exactly where it says. Git would also look for another
// place, but then it is not a diff against this content.
func (f fileDiff) apply(old string) (string, error) {
	have := strings.SplitAfter(old, "\n")
	if have[len(have)-1] == "" {
		have = have[:len(have)-1]
	}
	var out []string
	next := 0 // in have
	for _, h := range f.hunks {
		at := h.oldAt - 1
		if h.oldN == 0 {
			at++ // the line after which something comes in
		}
		if at < next || at > len(have) {
			return "", fmt.Errorf("%s: a hunk is out of place", f.path)
		}
		out = append(out, have[next:at]...)
		next = at
		if want := len(out) + min(h.newN, 1); h.newAt != want {
			return "", fmt.Errorf("%s: a hunk says line %d and means %d", f.path, h.newAt, want)
		}
		for _, l := range h.lines {
			op, text := l[0], l[1:]
			if op != '+' {
				if next >= len(have) || have[next] != text {
					return "", fmt.Errorf("%s: the diff does not fit the content", f.path)
				}
				next++
			}
			if op != '-' {
				out = append(out, text)
			}
		}
	}
	out = append(out, have[next:]...)
	for i, l := range out {
		if i < len(out)-1 && !strings.HasSuffix(l, "\n") {
			return "", fmt.Errorf("%s: a line without an end is not the last one", f.path)
		}
	}
	return strings.Join(out, ""), nil
}

// ParseDiffFiles gives the files that a diff changes. It refuses a diff that git could read in another way.
func ParseDiffFiles(diff string) ([]string, error) {
	files, _, err := parseDiff(diff)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.path
	}
	return names, nil
}
