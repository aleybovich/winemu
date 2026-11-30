package jit

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"reflect"
	"sync"
	"testing"

	"winemu/internal/cpu"
)

// readKey decodes appendKey's encoding (the proof that it is injective).
func readKey(t *testing.T, k []byte) (ip uint64, ops []cpu.OpView, broken Broken, count bool) {
	t.Helper()
	uv := func() uint64 {
		v, n := binary.Uvarint(k)
		if n <= 0 {
			t.Fatal("bad uvarint")
		}
		k = k[n:]
		return v
	}
	sv := func() int64 {
		v, n := binary.Varint(k)
		if n <= 0 {
			t.Fatal("bad varint")
		}
		k = k[n:]
		return v
	}
	broken, count = Broken(k[0]), k[1] == 1
	k = k[2:]
	ip = uv()
	ops = make([]cpu.OpView, uv())
	prev := ip
	for i := range ops {
		v := &ops[i]
		v.Kind = cpu.OpKind(k[0])
		m := uint16(k[1]) | uint16(k[2])<<8
		k = k[3:]
		for j, f := range [keySmall]*uint8{&v.Size, &v.R, &v.RM, &v.RSh, &v.RMSh, &v.Base, &v.Idx, &v.Scale, &v.Seg, &v.Sub, &v.Cnt, &v.Pre, &v.Extra} {
			if m&(1<<j) != 0 {
				*f = k[0]
				k = k[1:]
			}
		}
		v.Base ^= cpu.NoReg
		v.Idx ^= cpu.NoReg
		v.Mem, v.Ext = m&keyMem != 0, m&keyExt != 0
		v.IP = prev + uint64(sv())
		v.Next = v.IP + uv()
		if d := uv(); m&keyRel != 0 {
			v.Disp = v.Next + (d>>1 ^ -(d & 1))
		} else {
			v.Disp = d
		}
		v.Imm = uint64(sv())
		prev = v.Next
	}
	if len(k) != 0 {
		t.Fatalf("%d bytes left", len(k))
	}
	return
}

func randOp(r *rand.Rand, prev uint64) cpu.OpView {
	u8 := func() uint8 {
		switch r.Intn(3) {
		case 0:
			return 0
		case 1:
			return cpu.NoReg
		}
		return uint8(r.Intn(256))
	}
	u64 := func(near uint64) uint64 {
		switch r.Intn(5) {
		case 0:
			return 0
		case 1:
			return near + uint64(r.Intn(4000)) - 2000
		case 2:
			return uint64(r.Intn(256)) - 128
		case 3:
			return 1<<63 + uint64(r.Intn(3)) - 1
		}
		return r.Uint64()
	}
	v := cpu.OpView{Kind: cpu.OpKind(r.Intn(256)), Size: u8(), R: u8(), RM: u8(), RSh: u8(), RMSh: u8(), Base: u8(), Idx: u8(),
		Scale: u8(), Seg: u8(), Sub: u8(), Cnt: u8(), Pre: u8(), Extra: u8(), Mem: r.Intn(2) == 0, Ext: r.Intn(2) == 0}
	v.IP = prev
	if r.Intn(4) == 0 {
		v.IP = u64(prev)
	}
	v.Next = v.IP + uint64(r.Intn(16))
	if r.Intn(8) == 0 {
		v.Next = u64(v.IP)
	}
	v.Disp, v.Imm = u64(v.Next), u64(0)
	return v
}

// The key holds the block address, Broken, count and every field of every
// op: decoding it gives them back, so two different inputs of the translator
// never share a key. A new OpView field must be added to the key.
func TestJITReuseKeyRoundTrip(t *testing.T) {
	if n := reflect.TypeFor[cpu.OpView]().NumField(); n != 20 {
		t.Fatalf("cpu.OpView has %d fields: appendKey (and this test) cover 20", n)
	}
	r := rand.New(rand.NewSource(1))
	var key []byte
	total, nops := 0, 0
	for i := range 20000 {
		ip := r.Uint64() >> uint(r.Intn(64))
		ops := make([]cpu.OpView, r.Intn(6))
		prev := ip
		for j := range ops {
			ops[j] = randOp(r, prev)
			prev = ops[j].Next
		}
		broken, count := Broken(r.Intn(4)), r.Intn(2) == 0
		key = appendKey(key[:0], ip, ops, broken, count)
		total += len(key)
		nops += len(ops)
		gip, gops, gb, gc := readKey(t, key)
		if gip != ip || gb != broken || gc != count || !reflect.DeepEqual(gops, ops) {
			t.Fatalf("case %d: key of %#x %+v %d %v decodes to %#x %+v %d %v", i, ip, ops, broken, count, gip, gops, gb, gc)
		}
	}
	// a typical op: a few bytes instead of the 56 of an OpView
	typical := []cpu.OpView{
		{Kind: cpu.KindMovRM64, IP: 0x140001000, Next: 0x140001004, Disp: 0x18, Size: 8, R: 1, Base: 4, Idx: cpu.NoReg, Mem: true, Cnt: 1},
		{Kind: cpu.KindAdd64RI, IP: 0x140001004, Next: 0x140001008, Imm: 1, Size: 8, RM: 2, Base: cpu.NoReg, Idx: cpu.NoReg, Cnt: 2},
		{Kind: cpu.KindCmp64RRJ, IP: 0x140001008, Next: 0x14000100d, Disp: 0x140001040, Size: 8, R: 1, RM: 2, Base: cpu.NoReg, Idx: cpu.NoReg, Sub: 5, Cnt: 4, Extra: 1},
	}
	if n := len(appendKey(nil, 0x140001000, typical, BrokenNone, false)); n > 8+3*14 {
		t.Errorf("key of 3 typical ops is %d bytes", n)
	}
}

// fakeTranslation is a translation record for the store's unit tests (no
// arena): n exits, one of them linkable.
func fakeTranslation(n int) *translation {
	t := &translation{base: 0x1000, entry: 0x1000, chain: 0x1010, exits: make([]exitRec, n)}
	for i := range t.exits {
		t.exits[i] = exitRec{off: uint32(40 * i), link: noLink}
	}
	t.exits[0].link = 0
	t.links = []stubLink{{t: t, target: 0x401000, off: 0}}
	return t
}

func storeKey(i int) []byte  { return fmt.Appendf(nil, "key-%06d", i) }
func storeCode(i int) []byte { return bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 100+i%50) }

// The store: a template is stored at the second sighting of its key (at the
// first by default), found by its full key only, and the byte cap holds
// through second-chance FIFO eviction.
func TestJITReuseStoreCapAndEviction(t *testing.T) {
	st := newTplStore(ReuseConfig{StoreSecond: true})
	k, c := storeKey(1), storeCode(1)
	h := st.hash(k)
	if stored, _ := st.put(h, k, c, fakeTranslation(3)); stored || st.get(h, k) != nil {
		t.Fatal("stored at the first sighting")
	}
	if stored, _ := st.put(h, k, c, fakeTranslation(3)); !stored {
		t.Fatal("not stored at the second sighting")
	}
	if stored, _ := st.put(h, k, c, fakeTranslation(3)); stored {
		t.Fatal("stored twice")
	}
	tpl := st.get(h, k)
	if tpl == nil || !bytes.Equal(tpl.code(), c) || !bytes.Equal(tpl.key(), k) || tpl.entry != 0 || tpl.chain != 0x10 ||
		len(tpl.exits) != 3 || len(tpl.targets) != 1 || tpl.targets[0] != 0x401000 {
		t.Fatalf("template %+v", tpl)
	}
	if st.get(h, storeKey(2)) != nil { // same hash, another key: the full compare decides
		t.Fatal("found by the hash alone")
	}
	if got := st.bytes.Load(); got != tpl.bytes() || got != int64(tplOverhead+len(k)+len(c)+3*12+8) {
		t.Fatalf("accounted %d bytes", got)
	}
	if nil != newTplStore(ReuseConfig{Mode: ReuseOff}) {
		t.Fatal("a store for ReuseOff")
	}

	// cap: 64 shards of 1500 bytes; 4000 templates of about 500 bytes
	const maxBytes = tplShards * 1500
	st = newTplStore(ReuseConfig{MaxBytes: maxBytes})
	evicted, stored := 0, 0
	hot := storeKey(0)
	for i := range 4000 {
		k := storeKey(i)
		ok, ev := st.put(st.hash(k), k, storeCode(i), fakeTranslation(2))
		if !ok {
			t.Fatalf("template %d not stored", i)
		}
		stored++
		evicted += ev
		st.get(st.hash(hot), hot) // keeps its second chance
		if b := st.bytes.Load(); b > maxBytes {
			t.Fatalf("after %d templates: %d bytes stored, cap %d", i, b, maxBytes)
		}
	}
	live, sum := 0, int64(0)
	for i := range st.shards {
		sh := &st.shards[i]
		if sh.bytes > st.shardCap {
			t.Fatalf("shard %d holds %d bytes", i, sh.bytes)
		}
		n := 0
		for _, u := range sh.m {
			for ; u != nil; u = u.next {
				n++
				sum += u.bytes()
			}
		}
		if n != len(sh.queue)-sh.head {
			t.Fatalf("shard %d: %d templates in the map, %d in the queue", i, n, len(sh.queue)-sh.head)
		}
		live += n
	}
	if evicted == 0 || live != stored-evicted || sum != st.bytes.Load() {
		t.Fatalf("stored %d evicted %d live %d; %d bytes accounted, %d held", stored, evicted, live, st.bytes.Load(), sum)
	}
	if st.get(st.hash(hot), hot) == nil {
		t.Fatal("the template in use was evicted")
	}
	found := 0
	for i := range 4000 {
		k := storeKey(i)
		if tpl := st.get(st.hash(k), k); tpl != nil {
			found++
			if !bytes.Equal(tpl.code(), storeCode(i)) {
				t.Fatalf("template %d has another template's code", i)
			}
		}
	}
	if found != live {
		t.Fatalf("%d of %d live templates found", found, live)
	}
	// larger than a shard: never stored
	big := bytes.Repeat([]byte{1}, 2000)
	if ok, _ := st.put(st.hash(big), big, big, fakeTranslation(1)); ok {
		t.Fatal("stored a template larger than its shard's cap")
	}
}

// Goroutines sharing a store (run under -race): what a get returns is the
// template of exactly that key, with and without constant eviction.
func TestJITReuseStoreConcurrent(t *testing.T) {
	for _, maxBytes := range []int{0, tplShards * 1200} {
		st := newTplStore(ReuseConfig{MaxBytes: maxBytes, StoreSecond: maxBytes == 0})
		var wg sync.WaitGroup
		errs := make(chan string, 8)
		var hits [8]int
		for g := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := rand.New(rand.NewSource(int64(g)))
				for range 20000 {
					i := r.Intn(600)
					k := storeKey(i)
					h := st.hash(k)
					if tpl := st.get(h, k); tpl != nil {
						hits[g]++
						if !bytes.Equal(tpl.code(), storeCode(i)) || len(tpl.exits) != 1+i%3 {
							select {
							case errs <- fmt.Sprintf("key %d: wrong template", i):
							default:
							}
							return
						}
						continue
					}
					st.put(h, k, storeCode(i), fakeTranslation(1+i%3))
				}
			}()
		}
		wg.Wait()
		select {
		case e := <-errs:
			t.Fatal(e)
		default:
		}
		n := 0
		for _, h := range hits {
			n += h
		}
		if n == 0 || st.bytes.Load() <= 0 || maxBytes != 0 && st.bytes.Load() > int64(maxBytes) {
			t.Fatalf("cap %d: %d hits, %d bytes", maxBytes, n, st.bytes.Load())
		}
	}
}

// A shard full of templates that were all hit since they were queued: the
// put of a new one must not evict the newcomer itself (review finding 1.1:
// the second-chance scan rotated the whole queue, clearing every used bit,
// and then met the new template as the first unused one, so put reported it
// stored while it was already gone).
func TestJITReuseStorePutKeepsNewcomer(t *testing.T) {
	st := newTplStore(ReuseConfig{MaxBytes: tplShards * 4096}) // 4 KiB per shard
	tr := &translation{exits: make([]exitRec, 1)}
	code := make([]byte, 400)
	key := func(i int) []byte { return binary.LittleEndian.AppendUint64(nil, uint64(i)) }
	var keys [][]byte // keys of shard 0
	for i := 0; len(keys) < 40; i++ {
		if k := key(i); st.hash(k)&(tplShards-1) == 0 {
			keys = append(keys, k)
		}
	}
	one := int64(tplOverhead + 8 + len(code) + 12)
	n := 0
	for st.shards[0].bytes+one <= st.shardCap { // fill the shard up to its cap
		if stored, ev := st.put(st.hash(keys[n]), keys[n], code, tr); !stored || ev != 0 {
			t.Fatalf("filling, template %d: stored %v, %d evicted", n, stored, ev)
		}
		n++
	}
	for round := range 3 { // every stored template is hot; then a new one
		live := 0
		for _, k := range keys[:n+round] {
			if st.get(st.hash(k), k) != nil {
				live++
			}
		}
		if round == 0 && live != n {
			t.Fatalf("%d of %d stored templates found", live, n)
		}
		nk := keys[n+round]
		stored, ev := st.put(st.hash(nk), nk, code, tr)
		if !stored || ev != 1 {
			t.Fatalf("round %d: put of a new template into a full hot shard: stored %v, %d evicted, want true, 1", round, stored, ev)
		}
		if st.get(st.hash(nk), nk) == nil {
			t.Fatalf("round %d: put reported the template stored, but it is not in the store", round)
		}
		sh := &st.shards[0]
		if sh.bytes > st.shardCap || sh.bytes != st.bytes.Load() || int64(len(sh.queue)-sh.head)*one != sh.bytes {
			t.Fatalf("round %d: shard holds %d bytes in %d templates (cap %d, store %d)", round, sh.bytes, len(sh.queue)-sh.head, st.shardCap, st.bytes.Load())
		}
	}
}
