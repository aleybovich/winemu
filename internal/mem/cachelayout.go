package mem

import "unsafe"

// Layout of Cache for native code (the JIT's inline memory path,
// plan-jit.md rule 10), which reads the tables directly. For an address a:
//
//	chunk = a >> ChunkBits
//	slot  = chunk & (CacheEntries - 1)  (CacheIndex)
//	tag   = ^chunk                      (CacheTag; never 0, which marks an empty entry)
//	hit   = slot[way].tag == tag        for way 0, else way 1 (CacheWays entries per slot)
//	host  = slot[way].chunk + (a & (ChunkSize - 1))
//
// The Load and Store tables have CacheWays contiguous entries per slot (slot
// i at i*CacheWays*EntrySize); the Shared table has one.
// A hit of an n-byte access is usable only when it does not straddle the
// chunk: a&(ChunkSize-1) <= ChunkSize-n (Cache.R64 and friends). Load hits
// use the Load table, stores the Store table; chunks watched for code and
// shared-section chunks are never in the Store table (shared ones in neither).
// The Shared table (same index, tag and entry layout) holds only
// shared-section chunks, for loads and stores alike; native code uses it
// after a miss in Load/Store, for naturally aligned accesses only, with
// acquire/release instructions (Cache.fillShared, docs/jit.md).
// The Paged table (same index, tag, slot and entry layout as Load) holds
// the chunks with an uncommitted page (commit.go), which are never in Load
// or Store, for loads and stores alike; in place of the chunk pointer an
// entry has a pointer to the chunk's page record (pchunk): the chunk pointer
// at PagedChunk and two 16-bit words at PagedLoad and PagedStore with one
// bit per 4 KiB page of the chunk, bit i for the page at offset i*PageSize.
// Native code uses the table after a miss in both ways of Load/Store: a tag
// hit is usable only if the bit of every page of the access is set in the
// word for its kind, read at that access (the words change while entries
// stay); anything else is a miss.
// Entries are filled and discarded only by Go code (the Cache's slow paths
// and Sync); native code must only read them, and the page words.

// Each Cache table has CacheEntries = 1 << CacheBits entries.
const (
	CacheBits    = cacheBits
	CacheEntries = cacheSize
	CacheWays    = cacheWays // entries per slot of the Load and Store tables
)

// CacheIndex returns the slot of a's chunk in each Cache table, and CacheTag
// the tag a hit must find there. They are the functions the Cache itself
// uses; native code must compute the same from ChunkBits and CacheBits (cpu
// test TestJITCacheIndexAgrees).
func CacheIndex(a uint64) uintptr { return uintptr(cacheIndex(a)) }

// CacheTag: see CacheIndex.
func CacheTag(a uint64) uint64 { return cacheTag(a) }

// CacheLayout gives byte offsets inside a Cache and inside one table entry.
type CacheLayout struct {
	Load, Store uintptr // offset of way 0 of slot 0 of the load / store table from the start of Cache
	Shared      uintptr // offset of entry 0 of the shared-chunk table
	Paged       uintptr // offset of way 0 of slot 0 of the paged-chunk table (page record pointer at Chunk)
	EntrySize   uintptr // bytes per entry (entries are contiguous)
	Tag         uintptr // offset of the uint64 tag in an entry
	Chunk       uintptr // offset of the chunk pointer (base of ChunkSize host bytes) in an entry

	// offsets in the page record of a Paged entry
	PagedChunk            uintptr // the chunk pointer
	PagedLoad, PagedStore uintptr // uint16: pages loads / stores may access
}

// CacheTables is the layout of Cache.
var CacheTables = CacheLayout{
	Load:      unsafe.Offsetof(Cache{}.r),
	Store:     unsafe.Offsetof(Cache{}.w),
	Shared:    unsafe.Offsetof(Cache{}.s),
	EntrySize: unsafe.Sizeof(cacheEntry{}),
	Tag:       unsafe.Offsetof(cacheEntry{}.tag),
	Chunk:     unsafe.Offsetof(cacheEntry{}.c),

	Paged:      unsafe.Offsetof(Cache{}.p),
	PagedChunk: unsafe.Offsetof(pchunk{}.c),
	PagedLoad:  unsafe.Offsetof(pchunk{}.r),
	PagedStore: unsafe.Offsetof(pchunk{}.w),
}
