//go:build darwin || linux

package win

import (
	"testing"
	"time"
)

// A closed listener whose accepted connection lingers in TIME_WAIT does not
// keep its port: Windows lets the next bind+listen succeed at once (a server
// restart), with or without SO_EXCLUSIVEADDRUSE. A live listener still does.
func TestBindOverTimeWait(t *testing.T) {
	for _, exclusive := range []bool{false, true} {
		h := wsaInit(t)
		ls, port := listener4(t, h)
		c := h.call(ws2, "socket", 2, 1, 6)
		if r := h.call(ws2, "connect", c, sin(h, loop4, port), 16); r != 0 {
			t.Fatalf("connect err %d", h.lastError())
		}
		s := h.call(ws2, "accept", ls, 0, 0)
		if s == sockErr {
			t.Fatalf("accept err %d", h.lastError())
		}
		// the server side closes first, so its end (local port = the
		// listener's) is the one left in TIME_WAIT
		h.call(ws2, "closesocket", s)
		setNB(t, h, c, 1)
		buf, eof := h.alloc(4), false
		for i := 0; i < 1000 && !eof; i++ {
			if eof = h.call(ws2, "recv", c, buf, 4, 0) == 0; !eof {
				time.Sleep(time.Millisecond)
			}
		}
		if !eof {
			t.Fatalf("client saw no FIN, err %d", h.lastError())
		}
		h.call(ws2, "closesocket", c)
		h.call(ws2, "closesocket", ls)

		ls2 := h.call(ws2, "socket", 2, 1, 6)
		opt, ol := h.alloc(4), h.alloc(4)
		if exclusive {
			h.w32(opt, 1)
			if r := h.call(ws2, "setsockopt", ls2, wsSolSocket, wsSoExclusiveAddr, opt, 4); r != 0 {
				t.Fatalf("SO_EXCLUSIVEADDRUSE err %d", h.lastError())
			}
		}
		if r := h.call(ws2, "bind", ls2, sin(h, loop4, port), 16); r != 0 {
			t.Fatalf("exclusive=%v: bind over TIME_WAIT = %#x err %d", exclusive, r, h.lastError())
		}
		if r := h.call(ws2, "listen", ls2, 5); r != 0 {
			t.Fatalf("exclusive=%v: listen = %#x err %d", exclusive, r, h.lastError())
		}
		// the host option set for the bind is not the guest's
		h.w32(opt, 0xFFFF)
		h.w32(ol, 4)
		if r := h.call(ws2, "getsockopt", ls2, wsSolSocket, wsSoReuseAddr, opt, ol); r != 0 || h.r32(opt) != 0 {
			t.Fatalf("SO_REUSEADDR after bind = %d (r %#x err %d), want 0", h.r32(opt), r, h.lastError())
		}

		// a live listener keeps the port, also against SO_REUSEADDR-less and
		// exclusive binders
		s3 := h.call(ws2, "socket", 2, 1, 6)
		if r := h.call(ws2, "bind", s3, sin(h, loop4, port), 16); uint32(r) != 0xFFFFFFFF || h.lastError() != wsaEADDRINUSE {
			t.Fatalf("exclusive=%v: bind over live listener = %#x err %d, want WSAEADDRINUSE", exclusive, r, h.lastError())
		}
		// the failed socket is still unbound and usable
		if r := h.call(ws2, "bind", s3, sin(h, loop4, 0), 16); r != 0 {
			t.Fatalf("bind after failed bind = %#x err %d", r, h.lastError())
		}
		h.call(ws2, "closesocket", s3)
		h.call(ws2, "closesocket", ls2)
	}
}

// SO_REUSEADDR of a stream socket reads back as the guest set it, whatever
// the host socket carries.
func TestReuseAddrOptRoundTrip(t *testing.T) {
	h := wsaInit(t)
	s := h.call(ws2, "socket", 2, 1, 6)
	opt, ol := h.alloc(4), h.alloc(4)
	get := func() uint32 {
		t.Helper()
		h.w32(opt, 0xFFFF)
		h.w32(ol, 4)
		if r := h.call(ws2, "getsockopt", s, wsSolSocket, wsSoReuseAddr, opt, ol); r != 0 || h.r32(ol) != 4 {
			t.Fatalf("getsockopt = %#x len %d err %d", r, h.r32(ol), h.lastError())
		}
		return h.r32(opt)
	}
	set := func(v uint32) {
		t.Helper()
		h.w32(opt, v)
		if r := h.call(ws2, "setsockopt", s, wsSolSocket, wsSoReuseAddr, opt, 4); r != 0 {
			t.Fatalf("setsockopt err %d", h.lastError())
		}
	}
	if v := get(); v != 0 {
		t.Fatalf("default = %d", v)
	}
	set(5)
	if v := get(); v != 1 {
		t.Fatalf("after set = %d", v)
	}
	set(0)
	if r := h.call(ws2, "bind", s, sin(h, loop4, 0), 16); r != 0 {
		t.Fatalf("bind err %d", h.lastError())
	}
	if v := get(); v != 0 {
		t.Fatalf("after clear+bind = %d", v)
	}
	// datagram sockets keep passing the option through
	u := h.call(ws2, "socket", 2, 2, 17)
	h.w32(opt, 1)
	if r := h.call(ws2, "setsockopt", u, wsSolSocket, wsSoReuseAddr, opt, 4); r != 0 {
		t.Fatalf("udp setsockopt err %d", h.lastError())
	}
	h.w32(opt, 0)
	h.w32(ol, 4)
	if r := h.call(ws2, "getsockopt", u, wsSolSocket, wsSoReuseAddr, opt, ol); r != 0 || h.r32(opt) != 1 {
		t.Fatalf("udp getsockopt = %d (r %#x)", h.r32(opt), r)
	}
}
