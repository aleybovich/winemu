// Symbolic links, junction-aware walks and directory notifications as Go
// programs use them.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var fails int

func check(ok bool, format string, a ...any) {
	if !ok {
		fails++
		fmt.Printf("FAIL "+format+"\n", a...)
	}
}

func must(err error) {
	if err != nil {
		fmt.Println("FATAL", err)
		os.Exit(2)
	}
}

func main() {
	must(os.MkdirAll(`tree\a\b`, 0o755))
	must(os.WriteFile(`tree\a\b\f.txt`, []byte("data"), 0o644))
	must(os.WriteFile(`tree\.hidden`, nil, 0o644))
	must(os.Symlink(`a\b`, `tree\dlink`))
	must(os.Symlink(`a\b\f.txt`, `tree\flink`))
	must(os.Symlink(`gone`, `tree\dangling`))
	abs, _ := filepath.Abs(`tree\a`)
	must(os.Symlink(abs, `tree\abslink`))

	for l, want := range map[string]string{"dlink": `a\b`, "flink": `a\b\f.txt`, "dangling": "gone", "abslink": abs} {
		got, err := os.Readlink(`tree\` + l)
		check(err == nil && got == want, "readlink %s = %q, %v; want %q", l, got, err, want)
		st, err := os.Lstat(`tree\` + l)
		check(err == nil && st.Mode()&fs.ModeSymlink != 0, "lstat %s = %v, %v", l, st, err)
	}
	_, err := os.Readlink(`tree\a`)
	check(err != nil, "readlink of a directory")
	st, err := os.Stat(`tree\dlink`)
	check(err == nil && st.IsDir(), "stat dlink %v %v", st, err)
	st, err = os.Stat(`tree\flink`)
	check(err == nil && st.Size() == 4 && st.Mode().IsRegular(), "stat flink %v %v", st, err)
	_, err = os.Stat(`tree\dangling`)
	check(os.IsNotExist(err), "stat dangling: %v", err)
	b, err := os.ReadFile(`tree\dlink\f.txt`)
	check(err == nil && string(b) == "data", "read through the link: %q %v", b, err)
	p, err := filepath.EvalSymlinks(`tree\dlink\f.txt`)
	check(err == nil && p == `tree\a\b\f.txt`, "EvalSymlinks = %q %v", p, err)
	s1, _ := os.Stat(`tree\flink`)
	s2, _ := os.Stat(`tree\a\b\f.txt`)
	check(os.SameFile(s1, s2), "SameFile")

	var walked []string
	must(filepath.WalkDir("tree", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mark := ""
		if d.Type()&fs.ModeSymlink != 0 {
			mark = "@"
		} else if d.IsDir() {
			mark = "/"
		}
		walked = append(walked, filepath.ToSlash(p)+mark)
		return nil
	}))
	want := "tree/ tree/.hidden tree/a/ tree/a/b/ tree/a/b/f.txt tree/abslink@ tree/dangling@ tree/dlink@ tree/flink@"
	check(strings.Join(walked, " ") == want, "walk:\n got %s\nwant %s", strings.Join(walked, " "), want)
	ents, err := os.ReadDir("tree")
	check(err == nil && len(ents) == 6, "ReadDir: %v %v", ents, err)

	// RemoveAll removes links, not what they lead to
	must(os.MkdirAll(`other\keep`, 0o755))
	must(os.WriteFile(`other\keep\x`, nil, 0o644))
	must(os.Mkdir(`victim`, 0o755))
	keep, _ := filepath.Abs(`other\keep`)
	must(os.Symlink(keep, `victim\link`))
	check(os.RemoveAll("victim") == nil, "RemoveAll")
	_, err = os.Stat(`other\keep\x`)
	check(err == nil, "RemoveAll followed the link: %v", err)
	must(os.Rename(`tree\flink`, `tree\moved`))
	got, err := os.Readlink(`tree\moved`)
	check(err == nil && got == `a\b\f.txt`, "renamed link: %q %v", got, err)
	must(os.Remove(`tree\dlink`))
	_, err = os.Lstat(`tree\a\b`)
	check(err == nil, "removing a link removed its target")

	notify()
	if fails == 0 {
		fmt.Println("all ok")
	}
	os.Exit(fails)
}

// notify waits for a change notification with an event while other
// goroutines go on.
func notify() {
	dir, _ := syscall.UTF16PtrFromString("other")
	h, err := syscall.CreateFile(dir, syscall.FILE_LIST_DIRECTORY, 7, nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OVERLAPPED, 0)
	must(err)
	k32 := syscall.NewLazyDLL("kernel32.dll")
	ev, _, _ := k32.NewProc("CreateEventW").Call(0, 1, 0, 0)
	buf := make([]byte, 4096)
	ov := &syscall.Overlapped{HEvent: syscall.Handle(ev)}
	must(syscall.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), true, syscall.FILE_NOTIFY_CHANGE_FILE_NAME, nil, ov, 0))
	go func() {
		time.Sleep(50 * time.Millisecond)
		os.WriteFile(`other\keep\noticed`, nil, 0o644)
	}()
	r, err := syscall.WaitForSingleObject(syscall.Handle(ev), 10000)
	check(r == 0, "notification: wait %d %v", r, err)
	info := (*syscall.FileNotifyInformation)(unsafe.Pointer(&buf[0]))
	name := syscall.UTF16ToString(unsafe.Slice(&info.FileName, info.FileNameLength/2))
	check(info.Action == syscall.FILE_ACTION_ADDED && name == `keep\noticed`, "notification: %d %q", info.Action, name)
	syscall.CloseHandle(h)
}
