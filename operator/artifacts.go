package operator

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const maxArtifactBytes int64 = 256 << 20

func validRef(name string) bool {
	if !fs.ValidPath(name) || !filepath.IsLocal(name) || strings.ContainsAny(name, "\\\r\n\x00") {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}

func (c *invocation) root() (*os.Root, error) {
	if !filepath.IsAbs(c.artifactRoot) {
		return nil, errArtifact
	}
	info, err := os.Lstat(c.artifactRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errArtifact
	}
	root, err := os.OpenRoot(c.artifactRoot)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(actual, info) {
		_ = root.Close()
		return nil, errArtifact
	}
	return root, nil
}

// Stage through a rooted file handle. The CLI can safely reopen these copies.
// Preserve the capture mtime because Fabric uses it for undated backup evidence.
func (c *invocation) stage(ref string, directory bool) (string, error) {
	if !validRef(ref) {
		return "", errArtifact
	}
	root, err := c.root()
	if err != nil {
		return "", err
	}
	defer root.Close()
	info, err := root.Lstat(ref)
	if err != nil {
		return "", err
	}
	if info.IsDir() != directory {
		return "", errArtifact
	}
	if err = c.openWork(); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(c.work, "input-")
	if err != nil {
		return "", err
	}
	var count int
	budget := maxArtifactBytes
	err = fs.WalkDir(root.FS(), ref, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = c.ctx.Err(); err != nil {
			return err
		}
		count++
		if !validRef(name) || count > 8192 {
			return errArtifact
		}
		dest := filepath.Join(stage, name)
		if d.IsDir() {
			return os.MkdirAll(dest, 0700)
		} // #nosec G122 -- destination is in a private per-call directory.
		if !d.Type().IsRegular() {
			return errArtifact
		}
		return copyArtifact(root, name, dest, &budget)

	})
	if err != nil {
		return "", err
	}
	local := filepath.Join(stage, ref)
	c.refs[local] = ref
	return local, nil
}

func copyArtifact(root *os.Root, name, dest string, budget *int64) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	src, err := root.Open(name)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > *budget {
		return errArtifact
	}
	dst, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, err := io.Copy(dst, io.LimitReader(src, *budget+1))
	if err = errors.Join(err, dst.Close()); err != nil {
		return err
	}
	*budget -= n
	if *budget < 0 {
		return errArtifact
	}
	return os.Chtimes(dest, st.ModTime(), st.ModTime())
}

// Publish one complete native artifact at a fresh reference.
func (c *invocation) publish(name string) (string, error) {
	if !validRef(name) || filepath.Base(name) != name {
		return "", errArtifact
	}
	if err := c.ctx.Err(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(c.artifactRoot, 0700); err != nil {
		return "", err
	}
	root, err := c.root()
	if err != nil {
		return "", err
	}
	defer root.Close()
	file := filepath.Join(c.work, name)
	src, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxArtifactBytes {
		return "", errArtifact
	}
	dir := "fabric-" + rand.Text()
	if err = root.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	ref := filepath.Join(dir, name)
	dst, err := root.OpenFile(ref, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		_, err = io.Copy(dst, src)
		err = errors.Join(err, dst.Close(), c.ctx.Err())
	}
	if err != nil {
		_ = root.RemoveAll(dir)
		return "", err
	}
	c.refs[file] = ref
	return ref, nil
}
