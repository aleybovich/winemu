package win

// Host input that can keep a reader waiting: the terminal, a pipe, a FIFO or
// a socket behind the guest's standard input, and host FIFOs opened by name.
//
// A guest read becomes a hostRead request; only the calling guest thread
// waits for it (blockIO). Requests on one host file - by any guest process of
// the session - are served in order by one goroutine, which exists only while
// requests wait. It waits for the file to become readable without consuming
// anything, and then reads no more than the first request wants. So nothing
// is read ahead: what no guest asked for stays in the host file for another
// guest process, or for the shell after winemu. A request can be given up at
// any time (CancelSynchronousIo, the end of its thread or process); whatever
// was read for it goes to the next request, because every byte passes through
// hostInput.left.
//
// The terminal is also the console input buffer (INPUT_RECORDs). A console
// read with line input is one read of the terminal in its own line mode, so
// the host does the line editing. Everything else needs single keys: the
// terminal is raw from the first use of an event function (or while line
// input is off), and the keys are decoded one at a time (conkeys.go). Keys
// that were read but not consumed (PeekConsoleInput) begin the next line; at
// the end of the session they are typed into the terminal again, where the
// host allows it.

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"slices"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// console input modes
const (
	enableProcessedInput = 0x1
	enableLineInput      = 0x2
	enableEchoInput      = 0x4
	enableWindowInput    = 0x8
	enableVTInput        = 0x200
)

// escWait is how long the rest of a key sequence may follow its ESC.
const escWait = 50 * time.Millisecond

var (
	errIOAborted  = errors.New("operation aborted")        // ERROR_OPERATION_ABORTED
	errCtrlAbort  = errors.New("console read interrupted") // by Ctrl+C: succeeds without data
	maxHostRead   = 1 << 20                                // bytes of one host read
	maxTypeAhead  = 4096                                   // bytes typed again
	maxConEvents  = 4096                                   // records GetNumberOfConsoleInputEvents reads
	hostReadGrace = 2 * time.Millisecond                   // for a read that has its data ready
)

type hostInput struct {
	k    *Kernel
	f    *os.File
	tty  bool
	wait bool // a read can wait for input (not a regular file or the null device)

	mu      sync.Mutex // a leaf lock
	reqs    []*hostRead
	serving bool // the goroutine runs
	reading bool // it is inside a host read
	left    []byte
	leftAt  time.Time
	typed   int   // bytes of left typed while the terminal was raw: the begin of a line
	err     error // the host read that has not been reported yet (end of file)

	// console
	mode   uint32
	events []inRec
	pend   []byte     // rest of a line that did not fit into the caller's buffer
	low    uint16     // second unit of a character whose first one was read
	keys   *Emu       // the process that uses event functions: the terminal is raw
	saved  *termState // the terminal's own settings, once changed
	raw    bool       // the terminal is raw
	resize bool       // SIGWINCH is watched
}

// hostInput returns the session's input state for f.
func (k *Kernel) hostInput(f *os.File) *hostInput {
	k.inputMu.Lock()
	defer k.inputMu.Unlock()
	if in := k.inputs[f]; in != nil {
		return in
	}
	in := newHostInput(k, f)
	if k.inputs == nil {
		k.inputs = map[*os.File]*hostInput{}
	}
	k.inputs[f] = in
	return in
}

func newHostInput(k *Kernel, f *os.File) *hostInput {
	in := &hostInput{k: k, f: f, tty: isTerminal(f), mode: 0x1F7}
	in.wait = in.tty
	if st, err := f.Stat(); err == nil && st.Mode()&(os.ModeNamedPipe|os.ModeSocket) != 0 {
		in.wait = true
	}
	return in
}

// hostRead is a guest read of a hostInput.
type hostRead struct {
	in *hostInput
	// take moves what the request wants out of in (in.mu held) and reports
	// whether it is complete; end: nothing more will come for it.
	take   func(r *hostRead, end bool) bool
	want   func() int // bytes to read from the host next (nil: 1)
	line   bool       // a console line: Ctrl+C ends it
	keys   bool       // decodes keys
	data   []byte
	recs   []inRec
	key    inRec
	err    error
	done   bool
	ch     chan struct{} // closed when done
	closed func()        // called when it is done or given up
}

func (in *hostInput) submit(r *hostRead) {
	r.in, r.ch = in, make(chan struct{})
	in.mu.Lock()
	defer in.mu.Unlock()
	in.reqs = append(in.reqs, r)
	if !in.serving {
		in.serving = true
		go in.serve() // ends when no request waits (or soon after)
	}
}

// finish completes r with err; in.mu is held.
func (r *hostRead) finish(err error) {
	in := r.in
	r.err, r.done = err, true
	if i := slices.Index(in.reqs, r); i >= 0 {
		in.reqs = slices.Delete(in.reqs, i, i+1)
	}
	close(r.ch)
	if r.closed != nil {
		r.closed()
	}
	in.k.notify()
}

func (r *hostRead) finished() bool {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	return r.done
}

// cancel gives r up with err; it reports false if r was complete already.
func (r *hostRead) cancel(err error) bool {
	r.in.mu.Lock()
	defer r.in.mu.Unlock()
	if r.done {
		return false
	}
	r.giveBack()
	r.finish(err)
	return true
}

// discard gives r up for good: what was read for it is input again.
func (r *hostRead) discard() {
	if !r.cancel(errIOAborted) {
		r.in.mu.Lock()
		defer r.in.mu.Unlock()
		r.giveBack()
		r.in.k.notify()
	}
}

// giveBack puts what r took back in front of the unread input.
func (r *hostRead) giveBack() {
	in := r.in
	if len(r.data) > 0 {
		in.left = append(slices.Clone(r.data), in.left...)
	}
	if len(r.recs) > 0 {
		in.events = append(slices.Clone(r.recs), in.events...)
	}
	r.data, r.recs = nil, nil
	if r.err == io.EOF && in.tty {
		in.err = r.err
	}
}

// serve is the goroutine that serves the requests of in.
func (in *hostInput) serve() {
	in.mu.Lock()
	defer in.mu.Unlock()
	for len(in.reqs) > 0 {
		r := in.reqs[0]
		end := in.err != nil
		if r.take(r, end) {
			var err error
			if end && len(r.data) == 0 && len(r.recs) == 0 {
				err, in.err = in.err, nil
			}
			r.finish(err)
			continue
		}
		d := 500 * time.Millisecond
		if r.keys && len(in.left) > 0 {
			d = max(escWait-time.Since(in.leftAt), 0)
		}
		n := 1
		if r.want != nil {
			n = min(max(r.want(), 1), maxHostRead)
		}
		in.mu.Unlock()
		ready := selectRead(in.f, d)
		in.mu.Lock()
		if ready && len(in.reqs) > 0 && in.reqs[0] == r {
			in.readHost(n)
		}
	}
	in.serving = false
}

// readHost reads up to n bytes that are there; in.mu is held and released
// during the read.
func (in *hostInput) readHost(n int) {
	in.reading = true
	in.mu.Unlock()
	buf := make([]byte, n)
	n, err := in.f.Read(buf)
	in.mu.Lock()
	in.reading = false
	in.left = append(in.left, buf[:n]...)
	in.leftAt = time.Now()
	if err != nil {
		in.err = err
	}
}

// readable reports whether the host has input (or its end) right now and no
// request waits for it; in.mu is held.
func (in *hostInput) readable() bool {
	return !in.reading && in.err == nil && selectRead(in.f, 0)
}

// poll turns input the host has into events, at least n of them if there are
// as many. in.mu is held.
func (in *hostInput) poll(n int) {
	for len(in.events) < n {
		if in.decode() {
			continue
		}
		if len(in.reqs) > 0 || !in.readable() {
			return
		}
		in.readHost(1)
	}
}

// decode decodes the next key of in.left; in.mu is held.
func (in *hostInput) decode() bool {
	flush := in.err != nil || time.Since(in.leftAt) >= escWait
	recs, n := decodeKey(in.left, flush, in.mode&enableVTInput != 0)
	in.left = in.left[n:]
	in.events = append(in.events, recs...)
	return n > 0
}

// addEvents appends records to the console input buffer.
func (in *hostInput) addEvents(recs ...inRec) {
	in.mu.Lock()
	in.events = append(in.events, recs...)
	in.mu.Unlock()
	in.k.notify()
}

// hasInput reports whether the console input buffer has unread records.
func (in *hostInput) hasInput() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.events) > 0 || len(in.left) > 0 || in.err != nil || len(in.reqs) == 0 && in.readable()
}

// available returns the number of bytes that can be read without waiting.
func (in *hostInput) available() (n int, eof bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	n = len(in.left)
	if len(in.reqs) == 0 && !in.reading {
		if k, ok := hostPending(in.f); ok {
			n += k
		}
	}
	return n, n == 0 && (in.err != nil || len(in.reqs) == 0 && in.readable())
}

// ---------------------------------------------------------------------------
// the kinds of requests

// bytesRead asks for up to n bytes.
func bytesRead(n int) *hostRead {
	return &hostRead{
		take: func(r *hostRead, end bool) bool {
			in := r.in
			k := min(n, len(in.left))
			r.data, in.left = slices.Clone(in.left[:k]), in.left[k:]
			return k > 0 || end
		},
		want: func() int { return n },
	}
}

// lineRead asks for a line of at most n bytes (whole characters). From a
// terminal it is what the line mode delivers (a line, or what precedes a
// Ctrl+D); from other files the bytes up to the newline, one at a time.
func lineRead(in *hostInput, n int) *hostRead {
	ends := "\n"
	if in.tty {
		ends = "\n\r"
	}
	want := func() int { return 1 }
	if in.tty {
		want = func() int { return n - len(in.left) } // in.mu is held
	}
	return &hostRead{line: in.tty, want: want,
		take: func(r *hostRead, end bool) bool {
			if !end && !utf8.FullRune(in.left) {
				return false
			}
			_, first := utf8.DecodeRune(in.left)
			limit := max(n, first)
			k := bytes.IndexAny(in.left, ends) + 1
			switch {
			case k > 0 && k <= limit:
			case len(in.left) > limit:
				for k = limit; k > first && !utf8.RuneStart(in.left[k]); k-- { // whole characters
				}
			default:
				k = len(in.left)
				if !end && k < limit && (!in.tty || k <= in.typed || in.readable()) {
					return false
				}
			}
			r.data, in.left = slices.Clone(in.left[:k]), in.left[k:]
			in.typed = max(in.typed-k, 0)
			return true
		}}
}

// charsRead asks for the characters of keys, at least one and as many as are
// there up to n units (W) or bytes.
func charsRead(in *hostInput, n int, wide bool) *hostRead {
	size := 0
	return &hostRead{keys: true, take: func(r *hostRead, end bool) bool {
		for size < n {
			if ch, ok := in.popChar(); ok {
				r.data = utf8.AppendRune(r.data, ch)
				size += utf8.RuneLen(ch)
				if wide {
					size += len(utf16.Encode([]rune{ch})) - utf8.RuneLen(ch)
				}
				continue
			}
			if in.decode() {
				continue
			}
			break
		}
		return end || size >= n || size > 0 && !in.readable()
	}}
}

// popChar removes records up to the next key with a character.
func (in *hostInput) popChar() (rune, bool) {
	for len(in.events) > 0 {
		ev := in.events[0]
		in.events = in.events[1:]
		if ev.kind() != keyEvent || !ev.down() || ev.char() == 0 {
			continue
		}
		c := rune(ev.char())
		if utf16.IsSurrogate(c) {
			for j := range in.events { // the other half follows
				if e2 := in.events[j]; e2.kind() == keyEvent && e2.down() {
					in.events = in.events[j+1:]
					return utf16.DecodeRune(c, rune(e2.char())), true
				}
			}
			return utf8.RuneError, true
		}
		return c, true
	}
	return 0, false
}

// eventsRead asks for up to n input records, at least one.
func eventsRead(in *hostInput, n int) *hostRead {
	return &hostRead{keys: true, take: func(r *hostRead, end bool) bool {
		for len(in.events) < n && in.decode() {
		}
		if len(in.events) == 0 && !end || len(in.events) > 0 && len(in.events) < n && in.readable() && !end {
			return false
		}
		k := min(n, len(in.events))
		r.recs, in.events = slices.Clone(in.events[:k]), in.events[k:]
		return true
	}}
}

// getchRead asks for the next key _getch reports.
func getchRead(in *hostInput) *hostRead {
	return &hostRead{keys: true, take: func(r *hostRead, end bool) bool {
		for len(in.events) > 0 || in.decode() {
			ev := in.events[0]
			in.events = in.events[1:]
			if _, _, ok := getchCode(&ev); ok {
				r.recs = []inRec{ev}
				return true
			}
		}
		return end
	}}
}

// runeRead asks for one UTF-8 character.
func runeRead(in *hostInput) *hostRead {
	return &hostRead{take: func(r *hostRead, end bool) bool {
		if len(in.left) == 0 || !utf8.FullRune(in.left) && !end {
			return end
		}
		_, k := utf8.DecodeRune(in.left)
		r.data, in.left = slices.Clone(in.left[:k]), in.left[k:]
		return true
	}}
}

// hostRead runs the request mk makes for the calling thread. With parked the
// thread waits: the API call must return and is re-executed. obj and ov
// identify the operation for CancelIoEx.
func (e *Emu) hostRead(in *hostInput, obj any, ov uint64, mk func() *hostRead) (r *hostRead, parked bool) {
	t := e.Cur
	if r = t.hread; r != nil {
		if e.ioCancelled() && r.cancel(errIOAborted) || r.finished() {
			t.hread = nil
			e.endWaitIf()
			return r, false
		}
	} else {
		e.endWaitIf()
		r = mk()
		in.submit(r)
		if !in.wait || selectRead(in.f, 0) {
			select {
			case <-r.ch:
				return r, false
			case <-time.After(hostReadGrace):
			}
		}
		t.hread = r
	}
	e.blockIO(obj, ov, r.finished, true)
	return nil, true
}

// fifoOpen is the open of a host FIFO: it takes until another program opens
// the other end.
type fifoOpen struct {
	mu      sync.Mutex
	f       *os.File
	err     error
	done    bool
	dropped bool
}

func (o *fifoOpen) finished() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.done
}

// drop gives the open up; its goroutine stays until the open ends.
func (o *fifoOpen) drop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dropped = true; o.f != nil {
		o.f.Close()
	}
}

// openFIFO opens a host FIFO; with parked the thread waits.
func (e *Emu) openFIFO(host string, flags int) (f *os.File, err error, parked bool) {
	t := e.Cur
	o := t.hopen
	if o == nil {
		o = &fifoOpen{}
		go func() {
			f, err := os.OpenFile(host, flags&^(os.O_CREATE|os.O_TRUNC), 0)
			o.mu.Lock()
			o.f, o.err, o.done = f, err, true
			if o.dropped && f != nil {
				f.Close()
			}
			o.mu.Unlock()
			e.k.notify()
		}()
		for end := time.Now().Add(hostReadGrace); !o.finished() && time.Now().Before(end); {
			time.Sleep(50 * time.Microsecond)
		}
	} else if e.ioCancelled() {
		t.hopen = nil
		o.drop()
		return nil, errIOAborted, false
	}
	if !o.finished() {
		t.hopen = o
		e.blockIO(o, 0, o.finished, true)
		return nil, nil, true
	}
	t.hopen = nil
	e.endWaitIf()
	return o.f, o.err, false
}

// createFileParking is createFile for calls that may wait (and are then
// re-executed).
func (e *Emu) createFileParking(name string, access, share, disp, flags uint32) uint64 {
	t := e.Cur
	t.mayPark = true
	defer func() { t.mayPark = false }()
	return e.createFile(name, access, share, disp, flags)
}

// dropHostRead gives up the host read a thread that ends was waiting for.
func (t *Thread) dropHostRead() {
	if o := t.hopen; o != nil {
		t.hopen = nil
		o.drop()
	}
	if r := t.hread; r != nil {
		t.hread = nil
		r.discard()
	}
}

// hostFileRead is a read of up to n bytes from fo (fo.in is set).
func (e *Emu) hostFileRead(fo *fileObj, n int, ov uint64) (data []byte, err error, parked bool) {
	in := fo.in
	if n == 0 {
		return nil, nil, false
	}
	if !in.wait { // a regular file or the null device
		buf := make([]byte, n)
		in.mu.Lock()
		defer in.mu.Unlock()
		if k := copy(buf, in.left); k > 0 {
			in.left = in.left[k:]
			return buf[:k], nil, false
		}
		k, err := in.f.Read(buf)
		return buf[:k], err, false
	}
	if fo.console == 1 && in.tty {
		data, err, parked = e.conTextRead(in, fo, n, ov)
		const cooked = enableProcessedInput | enableLineInput
		if len(data) > 0 && data[0] == 0x1A && in.modeBits(cooked) == cooked {
			data = nil // a line that begins with Ctrl+Z is the end of the file
		}
		return data, err, parked
	}
	r, parked := e.hostRead(in, fo, ov, func() *hostRead {
		r := bytesRead(n)
		fo.keep() // the read goes on when the handle is closed
		r.closed = fo.drop
		return r
	})
	if parked {
		return nil, nil, true
	}
	return r.data, r.err, false
}

// ---------------------------------------------------------------------------
// console text

// takePend returns up to n bytes of the rest of an earlier read.
func (in *hostInput) takePend(n int) []byte {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.low != 0 {
		in.pend = append([]byte(string(utf8.RuneError)), in.pend...)
		in.low = 0
	}
	k := min(n, len(in.pend))
	b := in.pend[:k:k]
	in.pend = in.pend[k:]
	return b
}

// conText is a read of console text for at most n units (wide) or bytes; the
// text may be longer. EOF is no text.
func (e *Emu) conText(in *hostInput, obj any, n int, wide bool, ov uint64) (text []byte, err error, parked bool) {
	line := !in.tty || in.modeBits(enableLineInput) != 0
	r, parked := e.hostRead(in, obj, ov, func() *hostRead {
		switch {
		case line:
			if in.tty {
				in.setKeys(nil)
				e.con.echoLeft(in)
			}
			return lineRead(in, n)
		case in.modeBits(enableVTInput) != 0 && !in.hasEvents():
			return bytesRead(n)
		}
		return charsRead(in, n, wide)
	})
	if parked {
		return nil, nil, true
	}
	text = r.data
	if line {
		if k := len(text) - 1; k >= 0 && (text[k] == '\n' || text[k] == '\r' && in.tty) &&
			(in.modeBits(enableProcessedInput) != 0 || !in.tty) {
			if !bytes.HasSuffix(text, []byte("\r\n")) {
				text = append(text[:k:k], '\r', '\n')
			}
			e.con.vx, e.con.vy = 0, e.con.vy+1
		}
	}
	return text, r.err, false
}

func (in *hostInput) modeBits(m uint32) uint32 {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.mode & m
}

func (in *hostInput) hasEvents() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.events) > 0
}

// conTextRead is ReadFile on a terminal.
func (e *Emu) conTextRead(in *hostInput, obj any, n int, ov uint64) ([]byte, error, bool) {
	if e.Cur.hread == nil {
		if b := in.takePend(n); len(b) > 0 {
			return b, nil, false
		}
	}
	text, err, parked := e.conText(in, obj, n, false, ov)
	if parked || err != nil {
		return nil, err, parked
	}
	if len(text) > n {
		in.mu.Lock()
		in.pend = append(in.pend, text[n:]...)
		in.mu.Unlock()
		text = text[:n]
	}
	return text, nil, false
}

// conRead is ReadConsole: up to n units (wide) or bytes.
func (e *Emu) conRead(in *hostInput, obj any, n int, wide bool) (units []uint16, b []byte, err error, parked bool) {
	if !wide && in.tty {
		b, err, parked = e.conTextRead(in, obj, n, 0)
		return nil, b, err, parked
	}
	var text []byte
	if e.Cur.hread == nil {
		in.mu.Lock()
		text, in.pend = in.pend, nil
		if in.low != 0 {
			units, in.low = []uint16{in.low}, 0
		}
		in.mu.Unlock()
	}
	if len(text) == 0 && len(units) == 0 {
		text, err, parked = e.conText(in, obj, n, wide, 0)
		if parked || err != nil {
			return nil, nil, err, parked
		}
	}
	if !wide {
		k := min(n, len(text))
		for k > 0 && k < len(text) && !utf8.RuneStart(text[k]) {
			k--
		}
		in.putPend(text[k:], 0)
		return nil, text[:k], nil, false
	}
	for len(text) > 0 && len(units) < n {
		r, k := utf8.DecodeRune(text)
		text = text[k:]
		units = utf16.AppendRune(units, r)
	}
	low := uint16(0)
	if len(units) > n { // half of a surrogate pair
		low, units = units[n], units[:n]
	}
	in.putPend(text, low)
	return units, nil, nil, false
}

func (in *hostInput) putPend(b []byte, low uint16) {
	if len(b) == 0 && low == 0 {
		return
	}
	in.mu.Lock()
	in.pend = append(slices.Clone(b), in.pend...)
	in.low = low
	in.mu.Unlock()
}

// ---------------------------------------------------------------------------
// terminal modes

// setMode is SetConsoleMode on the console input.
func (in *hostInput) setMode(m uint32) {
	if !in.tty {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if m&enableLineInput != 0 && in.mode&enableLineInput == 0 {
		in.keys = nil
	}
	in.mode = m
	in.applyLocked()
	if m&enableWindowInput != 0 && !in.resize && winchSignal != nil {
		in.resize = true
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, winchSignal)
		go func() { // owner: the session; ends with the host process
			for range ch {
				in.resized()
			}
		}()
	}
}

// resized records a window size change; a second one before the first was
// read replaces it.
func (in *hostInput) resized() {
	w, h, ok := termSize(in.f)
	if !ok {
		return
	}
	in.mu.Lock()
	if in.mode&enableWindowInput != 0 {
		if n := len(in.events); n > 0 && in.events[n-1].kind() == resizeEvent {
			in.events = in.events[:n-1]
		}
		in.events = append(in.events, resizeRec(w, h))
	}
	in.mu.Unlock()
	in.k.notify()
}

// setKeys makes the terminal deliver single keys for the event functions of
// process e (nil: back to what the console mode says). A console line being
// read keeps the line mode.
func (in *hostInput) setKeys(e *Emu) {
	if !in.tty {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if e != nil && slices.ContainsFunc(in.reqs, func(r *hostRead) bool { return r.line }) {
		return
	}
	if in.keys != e {
		in.keys = e
		in.applyLocked()
	}
}

// release ends e's use of event functions (process exit).
func (in *hostInput) release(e *Emu) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.keys == e {
		in.keys = nil
		in.applyLocked()
	}
}

// applyLocked gives the terminal the settings the console mode asks for.
func (in *hostInput) applyLocked() {
	raw := in.keys != nil || in.mode&enableLineInput == 0
	echo := in.mode&enableEchoInput != 0
	processed := in.mode&enableProcessedInput != 0
	if in.saved == nil {
		if !raw && echo && processed {
			return
		}
		t, ok := getTerm(in.f)
		if !ok {
			return
		}
		in.saved = t
	}
	in.setTermLocked(consoleTerm(*in.saved, raw, echo, processed), raw)
}

// setTermLocked changes the terminal settings. Going from raw to line mode,
// the keys typed so far become the beginning of the next line. (Typing them
// again would mix them up with what is typed at this moment, and leaving them
// to the terminal driver loses their meaning: it may not edit them.)
func (in *hostInput) setTermLocked(t *termState, raw bool) {
	if in.raw && !raw {
		in.takeKeys()
		in.leftAt, in.typed = time.Time{}, len(in.left)
	}
	in.raw = raw
	setTerm(in.f, t)
}

// takeKeys makes left the characters of all keys typed into the raw terminal,
// with Backspace applied.
func (in *hostInput) takeKeys() {
	for len(in.reqs) == 0 && len(in.left) < maxTypeAhead && in.readable() {
		in.readHost(1)
	}
	in.leftAt = time.Time{} // nothing follows
	for in.mode&enableVTInput == 0 && in.decode() {
	}
	var typed []byte
	rest := in.events[:0:0]
	for len(in.events) > 0 {
		ev := in.events[0]
		if ev.kind() != keyEvent || !ev.down() || ev.char() == 0 {
			in.events = in.events[1:]
			if ev.kind() != keyEvent {
				rest = append(rest, ev)
			}
			continue
		}
		if ch, _ := in.popChar(); ch == '\b' {
			_, n := utf8.DecodeLastRune(typed)
			typed = typed[:len(typed)-n]
		} else {
			typed = utf8.AppendRune(typed, ch)
		}
	}
	in.events = rest
	in.left = append(typed, in.left...)
}

// reapply sets the terminal up again (after the program was stopped and
// continued).
func (in *hostInput) reapply() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.saved != nil {
		in.applyLocked()
	}
}

// restore gives the terminal back the settings it had, and the input no
// guest consumed.
func (in *hostInput) restore() {
	if !in.tty {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.saved == nil {
		return
	}
	in.keys = nil
	if in.raw && (len(in.left) > 0 || len(in.events) > 0) {
		in.takeKeys() // with what follows them in the terminal
	}
	in.raw = false
	setTerm(in.f, in.saved)
	in.saved = nil
	in.left = in.left[typeInto(in.f, in.left):]
}

// restoreTerminal gives the host terminal back (end of the session).
func (k *Kernel) restoreTerminal() {
	for _, in := range k.hostInputs() {
		in.restore()
	}
}

// flush is FlushConsoleInputBuffer.
func (in *hostInput) flush() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.events, in.pend, in.low = nil, nil, 0
	if in.tty {
		in.left = nil
		flushInput(in.f)
	}
}

// abortLines ends the console line reads (Ctrl+C).
func (in *hostInput) abortLines() {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, r := range slices.Clone(in.reqs) {
		if r.line {
			r.giveBack()
			r.finish(errCtrlAbort)
		}
	}
}

// conWait is the console input as an object to wait for: it is signalled
// while the input buffer has records.
type conWait struct{ in *hostInput }

func (c conWait) signaled(*Thread) bool { return c.in.hasInput() }
func (c conWait) acquire(*Thread)       {}
