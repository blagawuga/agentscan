package gitcheck

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Blobs maps a path, relative to the directory asked about, to the object ids of
// the versions git holds.
type Blobs map[string][]string

func (b Blobs) add(path, id string) {
	if strings.Trim(id, "0") == "" {
		return
	}
	for _, have := range b[path] {
		if have == id {
			return
		}
	}
	b[path] = append(b[path], id)
}

// Staged lists the index entries under dir that match the pathspecs.
func Staged(dir string, specs []string) (Blobs, error) {
	out, err := output(git(dir, append([]string{"ls-files", "-s", "-z", "--"}, specs...)...))
	if err != nil {
		return nil, err
	}
	b := Blobs{}
	for _, rec := range strings.Split(string(out), "\x00") {
		// "<mode> <object> <stage>\t<path>"
		meta, path, ok := strings.Cut(rec, "\t")
		if f := strings.Fields(meta); ok && len(f) == 3 {
			b.add(path, f[1])
		}
	}
	return b, nil
}

// History lists every version, on any branch, of the files under dir that match
// the pathspecs.
func History(dir string, specs []string) (Blobs, error) {
	args := []string{"-c", "log.showSignature=false", "log", "--all", "-m", "--raw", "-z",
		"--no-renames", "--no-abbrev", "--relative", "--format=", "--"}
	out, err := output(git(dir, append(args, specs...)...))
	if err != nil {
		return nil, err
	}
	b := Blobs{}
	fields := strings.Split(string(out), "\x00")
	for i := 0; i+1 < len(fields); i++ {
		// ":<mode> <mode> <old> <new> <status>" NUL "<path>"
		meta := strings.TrimSpace(fields[i])
		if !strings.HasPrefix(meta, ":") {
			continue
		}
		if f := strings.Fields(meta); len(f) == 5 {
			b.add(fields[i+1], f[2])
			b.add(fields[i+1], f[3])
		}
		i++
	}
	return b, nil
}

// Head lists the files under dir as committed in HEAD.
func Head(dir string) (Blobs, error) {
	b := Blobs{}
	if _, err := output(git(dir, "rev-parse", "-q", "--verify", "HEAD")); err != nil {
		if exitedOne(err) {
			return b, nil // no commits yet
		}
		return nil, err
	}
	out, err := output(git(dir, "ls-tree", "-r", "-z", "HEAD"))
	if err != nil {
		return nil, err
	}
	for _, rec := range strings.Split(string(out), "\x00") {
		// "<mode> blob <object>\t<path>"
		meta, path, ok := strings.Cut(rec, "\t")
		if f := strings.Fields(meta); ok && len(f) == 3 && f[1] == "blob" {
			b.add(path, f[2])
		}
	}
	return b, nil
}

// Contents reads raw objects, so no filters run. Objects that are not present
// locally (a partial clone) are left out of the result.
func Contents(dir string, ids []string) (map[string][]byte, error) {
	cmd := git(dir, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	out, err := output(cmd)
	if err != nil {
		return nil, err
	}
	res := map[string][]byte{}
	r := bufio.NewReader(bytes.NewReader(out))
	for {
		header, err := r.ReadString('\n')
		if err == io.EOF {
			return res, nil
		}
		f := strings.Fields(header)
		if len(f) == 2 && f[1] == "missing" {
			continue
		}
		if len(f) != 3 {
			return nil, fmt.Errorf("unexpected git cat-file output")
		}
		size, err := strconv.Atoi(f[2])
		if err != nil {
			return nil, err
		}
		body := make([]byte, size+1) // content and a trailing newline
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		res[f[0]] = body[:size]
	}
}
