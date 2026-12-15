package cfgws

import (
	"os"
	"path/filepath"
	"testing"
)

// atomicWrite never writes through a link placed next to or at the target.
func TestAtomicWriteNoSymlinkFollow(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "Caddyfile")
	// the old fixed temporary name and the target itself as links
	_ = os.Symlink(outside, target+".sentinel-tmp")
	_ = os.Symlink(outside, target)
	if err := atomicWrite(target, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "unchanged" {
		t.Fatalf("write followed a link: %q", b)
	}
	if st, err := os.Lstat(target); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("target is not a regular file: %v %v", st, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
}

// Audit M-14: links in the path or at the file never lead out of the
// workspace – neither for reading nor for writing.
func TestSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.conf"), []byte("secret"), 0o600)
	main := filepath.Join(dir, "Caddyfile")
	_ = os.WriteFile(main, []byte(":80"), 0o644)
	_ = os.Symlink(outside, filepath.Join(dir, "sites"))
	_ = os.Symlink(filepath.Join(outside, "secret.conf"), filepath.Join(dir, "link.conf"))
	w, _ := New(main, t.TempDir())
	if _, err := w.Read("sites/secret.conf"); err == nil {
		t.Error("read through a linked directory")
	}
	if _, err := w.Read("link.conf"); err == nil {
		t.Error("read through a linked file")
	}
	if err := w.Write(map[string]string{"sites/new.conf": "x"}); err == nil {
		t.Error("write through a linked directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "new.conf")); err == nil {
		t.Error("file created outside")
	}
	// normal sub directories still work
	if err := w.Write(map[string]string{"conf.d/a.conf": "a", "Caddyfile": "import conf.d/*"}); err != nil {
		t.Fatal(err)
	}
	if s, _ := w.Read("conf.d/a.conf"); s != "a" {
		t.Errorf("read back: %q", s)
	}
}

// A failing file leaves all files of the update unchanged.
func TestWriteAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "Caddyfile")
	_ = os.WriteFile(main, []byte("old"), 0o644)
	w, _ := New(main, t.TempDir())
	err := w.Write(map[string]string{"Caddyfile": "new", "../escape.conf": "x"})
	if err == nil {
		t.Fatal("invalid path accepted")
	}
	if b, _ := os.ReadFile(main); string(b) != "old" {
		t.Errorf("main changed although the update failed: %q", b)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".*sentinel-tmp*")); len(m) > 0 {
		t.Errorf("temporary files left: %v", m)
	}
}
