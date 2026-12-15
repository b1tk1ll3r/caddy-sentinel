package store

import (
	"os"
	"path/filepath"
	"testing"
)

// Audit M-12: the full database copy is consistent, readable only by the
// owner and never overwrites a file.
func TestBackupDB(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.SetSetting("x", map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copy.db")
	if err := BackupDB(dir, dst); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dst)
	if err != nil || st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("copy: %v %v", st.Mode(), err)
	}
	// the copy holds the data
	_ = os.Rename(dst, filepath.Join(filepath.Dir(dst), "sentinel.db"))
	c, err := Open(filepath.Dir(dst))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]int
	if ok, err := c.GetSetting("x", &v); !ok || err != nil || v["a"] != 1 {
		t.Errorf("copy content: %v %v %v", ok, err, v)
	}
	c.Close()
	_ = os.Rename(filepath.Join(filepath.Dir(dst), "sentinel.db"), dst)
	if err := BackupDB(dir, dst); err == nil {
		t.Error("existing file overwritten")
	}
}
