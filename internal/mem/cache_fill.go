package mem

// FillLoad enters a's private chunk into the load table (a paged one into
// the paged table), as the scalar load slow paths do after an access at a
// (nothing for a shared-section or absent chunk). For callers that performed the access with Memory.Read.
//
// The caller's access may have missed without a miss in way 0 (an access
// straddling the chunk end), so a chunk already in way 0 stays as it is:
// loadSlow would fill it again and drop the slot's other chunk. The Sync is
// the scalar slow paths' one after their Memory slow path.
func (k *Cache) FillLoad(m *Memory, a uint64) {
	k.Sync(m)
	if k.load(m, a) == nil {
		k.loadSlow(m, a)
	}
	k.fillPaged(m, a)
}

// FillStore is FillLoad for the store table (nothing for a chunk that is not
// in w1: watched code, shared section, fast writes disabled). For callers
// that performed the access with Memory.Write.
func (k *Cache) FillStore(m *Memory, a uint64) {
	k.Sync(m)
	if k.store(m, a) == nil {
		k.storeSlow(m, a)
	}
	k.fillPaged(m, a)
}
