// Console control events and blocking standard input as Go programs use
// them; the first argument selects the part.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

var generateCtrlEvent = syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")

func generate(ev, group int) {
	if r, _, err := generateCtrlEvent.Call(uintptr(ev), uintptr(group)); r == 0 {
		fmt.Println("GenerateConsoleCtrlEvent:", err)
		os.Exit(3)
	}
}

func main() {
	switch os.Args[1] {
	case "notify": // prints the signals it gets until SIGTERM, "quit" or the n-th one
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		fmt.Println(os.Args[2], "ready")
		n := 1
		if len(os.Args) > 3 {
			fmt.Sscan(os.Args[3], &n)
		}
		for range n {
			s := <-ch
			fmt.Println(os.Args[2], "got", s)
		}
	case "stubborn": // reacts to nothing
		ch := make(chan os.Signal, 4)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		fmt.Println("ready")
		for {
			time.Sleep(time.Second)
		}
	case "plain":
		go func() {
			for {
				time.Sleep(time.Millisecond)
			}
		}()
		fmt.Println("ready")
		time.Sleep(time.Hour)
	case "server":
		server()
	case "reader": // a ticker runs while standard input is read
		var ticks atomic.Int32
		go func() {
			for range time.Tick(10 * time.Millisecond) {
				ticks.Add(1)
			}
		}()
		sc := bufio.NewScanner(os.Stdin)
		fmt.Println("ready")
		for sc.Scan() {
			fmt.Printf("line %q ticks %v\n", sc.Text(), ticks.Swap(0) >= 10)
		}
		fmt.Println("eof", sc.Err())
	case "parent": // a child in a new process group and one in this group
		parent()
	case "share": // parent and child read the same standard input in turn
		share()
	case "copy": // copies n bytes of standard input (0: all)
		var n int64
		fmt.Sscan(os.Args[2], &n)
		var err error
		if n == 0 {
			_, err = io.Copy(os.Stdout, os.Stdin)
		} else {
			_, err = io.CopyN(os.Stdout, os.Stdin, n)
		}
		if err != nil {
			os.Exit(4)
		}
	}
}

func server() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Println("in request")
		<-release
		fmt.Fprintln(w, "done")
	})}
	go srv.Serve(l)
	go func() { io.Copy(io.Discard, os.Stdin) }() // a thread blocked in a host read
	go func() {
		r, err := http.Get("http://" + l.Addr().String())
		if err != nil {
			fmt.Println("client", err)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Printf("client got %q\n", b)
	}()
	<-ctx.Done()
	fmt.Println("shutting down")
	time.AfterFunc(200*time.Millisecond, func() { close(release) })
	if err := srv.Shutdown(context.Background()); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	time.Sleep(50 * time.Millisecond)
	fmt.Println("bye")
}

func start(flags uint32, args ...string) (*exec.Cmd, *bufio.Scanner) {
	c := exec.Command(os.Args[0], args...)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
	out, err := c.StdoutPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(2)
	}
	sc := bufio.NewScanner(out)
	sc.Scan()
	fmt.Println(sc.Text())
	return c, sc
}

func finish(c *exec.Cmd, sc *bufio.Scanner) {
	for sc.Scan() {
		fmt.Println(sc.Text())
	}
	c.Wait()
	fmt.Printf("exit %#x\n", uint32(c.ProcessState.ExitCode()))
}

func parent() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt)
	const newGroup = syscall.CREATE_NEW_PROCESS_GROUP
	own, ownOut := start(newGroup, "notify", "own", "1")
	plain, plainOut := start(newGroup, "plain")
	same, sameOut := start(0, "notify", "same", "1")
	generate(syscall.CTRL_C_EVENT, 0) // not for the new groups
	fmt.Println("parent got", <-ch)
	finish(same, sameOut)
	generate(syscall.CTRL_BREAK_EVENT, own.Process.Pid)
	finish(own, ownOut)
	generate(syscall.CTRL_BREAK_EVENT, plain.Process.Pid)
	finish(plain, plainOut)
	select {
	case s := <-ch:
		fmt.Println("parent also got", s)
	case <-time.After(100 * time.Millisecond):
	}
}

func share() {
	for i := range 4 {
		buf := make([]byte, 10)
		if _, err := io.ReadFull(os.Stdin, buf); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Printf("parent %d: %s\n", i, buf)
		n := "10"
		if i == 3 {
			n = "0"
		}
		c := exec.Command(os.Args[0], "copy", n)
		c.Stdin = os.Stdin
		out, err := c.Output()
		fmt.Printf("child %d: %s %v\n", i, out, err)
	}
}
