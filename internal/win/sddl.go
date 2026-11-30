package win

// Well-known SIDs, the security descriptor string format (SDDL), and the
// remaining queries on security descriptors.

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// wellKnownSids are the WELL_KNOWN_SID_TYPE values that need no domain.
var wellKnownSids = map[uint32]sid{
	0: newSid(0, 0), 1: newSid(1, 0), 2: newSid(2, 0), 3: newSid(3, 0), 4: newSid(3, 1), 5: newSid(3, 2), 6: newSid(3, 3),
	7: newSid(5), 8: newSid(5, 1), 9: newSid(5, 2), 10: newSid(5, 3), 11: newSid(5, 4), 12: newSid(5, 6), 13: newSid(5, 7),
	14: newSid(5, 8), 15: newSid(5, 9), 16: newSid(5, 10), 17: newSid(5, 11), 18: newSid(5, 12), 19: newSid(5, 13),
	20: newSid(5, 14), 21: newSid(5, 5), 22: newSid(5, 18), 23: newSid(5, 19), 24: newSid(5, 20), 25: newSid(5, 32),
	26: newSid(5, 32, 544), 27: newSid(5, 32, 545), 28: newSid(5, 32, 546), 29: newSid(5, 32, 547), 30: newSid(5, 32, 548),
	31: newSid(5, 32, 549), 32: newSid(5, 32, 550), 33: newSid(5, 32, 551), 34: newSid(5, 32, 552), 35: newSid(5, 32, 554),
	36: newSid(5, 32, 555), 37: newSid(5, 32, 556),
	51: newSid(5, 64, 10), 52: newSid(5, 64, 21), 53: newSid(5, 64, 14), 54: newSid(5, 15), 55: newSid(5, 1000),
	56: newSid(5, 32, 557), 57: newSid(5, 32, 558), 58: newSid(5, 32, 559), 59: newSid(5, 32, 560), 60: newSid(5, 32, 561),
	61: newSid(5, 32, 562), 62: newSid(5, 32, 568), 63: newSid(5, 17), 64: newSid(5, 32, 569),
	65: newSid(16, 0), 66: newSid(16, 4096), 67: newSid(16, 8192), 68: newSid(16, 12288), 69: newSid(16, 16384),
	70: newSid(5, 33), 71: newSid(3, 4), 76: newSid(5, 32, 573), 78: newSid(5, 32, 574), 79: newSid(16, 8448),
	84: newSid(15, 2, 1),
}

// wellKnownRids are the WELL_KNOWN_SID_TYPE values relative to a domain.
var wellKnownRids = map[uint32]uint32{38: 500, 39: 501, 40: 502, 41: 512, 42: 513, 43: 514, 44: 515, 45: 516, 46: 517,
	47: 518, 48: 519, 49: 520, 50: 553, 72: 571, 73: 572, 74: 498, 75: 521, 77: 498}

// ---------------------------------------------------------------------------
// SDDL

type sddlName struct {
	name string
	bits uint32
}

// sddlRights are the access-right abbreviations; those for a whole object
// type come first so that formatting prefers them.
var sddlRights = []sddlName{
	{"FA", 0x1F01FF}, {"FR", 0x120089}, {"FW", 0x120116}, {"FX", 0x1200A0},
	{"KA", 0xF003F}, {"KR", 0x20019}, {"KX", 0x20019}, {"KW", 0x20006},
	{"GA", 0x10000000}, {"GR", 0x80000000}, {"GW", 0x40000000}, {"GX", 0x20000000},
	{"RC", 0x20000}, {"SD", 0x10000}, {"WD", 0x40000}, {"WO", 0x80000},
	{"CC", 1}, {"DC", 2}, {"LC", 4}, {"SW", 8}, {"RP", 0x10}, {"WP", 0x20}, {"DT", 0x40}, {"LO", 0x80}, {"CR", 0x100},
}

// sddlLabelRights are the rights of a mandatory label ACE.
var sddlLabelRights = []sddlName{{"NW", 1}, {"NR", 2}, {"NX", 4}}

var sddlAceFlags = []sddlName{{"OI", 1}, {"CI", 2}, {"NP", 4}, {"IO", 8}, {"ID", 0x10}, {"SA", 0x40}, {"FA", 0x80}}

var sddlAceTypes = []sddlName{{"A", 0}, {"D", 1}, {"AU", 2}, {"AL", 3}, {"OA", 5}, {"OD", 6}, {"OU", 7}, {"OL", 8}, {"ML", 0x11}}

const aceLabelType = 0x11

func sddlTokens(s string, names []sddlName) (bits uint32, ok bool) {
	for s != "" {
		found := false
		for _, n := range names {
			if len(s) >= len(n.name) && strings.EqualFold(s[:len(n.name)], n.name) {
				bits |= n.bits
				s = s[len(n.name):]
				found = true
				break
			}
		}
		if !found {
			return 0, false
		}
	}
	return bits, true
}

// parseAce parses the text between the parentheses of an ACE.
func parseAce(s string) (b []byte, sacl bool, code uint32) {
	f := strings.Split(s, ";")
	if len(f) < 6 || len(f) > 7 || len(f) == 7 && f[6] != "" {
		return nil, false, errInvalidAcl
	}
	typ := uint32(0xFF)
	for _, t := range sddlAceTypes {
		if strings.EqualFold(f[0], t.name) {
			typ = t.bits
		}
	}
	if typ == 0xFF {
		return nil, false, errInvalidAcl
	}
	flags, ok := sddlTokens(f[1], sddlAceFlags)
	if !ok {
		return nil, false, errInvalidAcl
	}
	rights := sddlRights
	if typ == aceLabelType {
		rights = sddlLabelRights
	}
	mask, ok := sddlTokens(f[2], rights)
	if !ok {
		v, err := strconv.ParseUint(f[2], 0, 32)
		if err != nil {
			return nil, false, errInvalidAcl
		}
		mask = uint32(v)
	}
	who, ok := parseSid(f[5])
	if !ok {
		return nil, false, errInvalidSid
	}
	b = make([]byte, 8)
	b[0], b[1] = byte(typ), byte(flags)
	binary.LittleEndian.PutUint32(b[4:], mask)
	if typ >= 5 && typ <= 8 { // object ACE: flags and GUIDs
		var objFlags uint32
		var guids []byte
		for i, g := range f[3:5] {
			if g == "" {
				continue
			}
			v, ok := parseGUID(g, false)
			if !ok {
				return nil, false, errInvalidAcl
			}
			objFlags |= 1 << i
			guids = append(guids, v...)
		}
		b = binary.LittleEndian.AppendUint32(b, objFlags)
		b = append(b, guids...)
	} else if f[3] != "" || f[4] != "" {
		return nil, false, errInvalidAcl
	}
	b = append(b, who.bytes()...)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	return b, typ == 2 || typ == 3 || typ == 7 || typ == 8 || typ == aceLabelType, 0
}

// parseAcl parses "<flags>(ace)(ace)..."; it returns the ACL (nil for
// NO_ACCESS_CONTROL) and the control bits for a DACL.
func parseAcl(s string, sacl bool) (acl []byte, ctl uint16, code uint32) {
	i := strings.IndexByte(s, '(')
	flags, rest := s, ""
	if i >= 0 {
		flags, rest = s[:i], s[i:]
	}
	if strings.EqualFold(flags, "NO_ACCESS_CONTROL") && rest == "" && !sacl {
		return nil, 0, 0
	}
	for flags != "" {
		switch up := strings.ToUpper(flags); {
		case strings.HasPrefix(up, "P"):
			ctl |= 0x1000 // SE_DACL_PROTECTED
			flags = flags[1:]
		case strings.HasPrefix(up, "AR"):
			ctl |= 0x100
			flags = flags[2:]
		case strings.HasPrefix(up, "AI"):
			ctl |= 0x400
			flags = flags[2:]
		default:
			return nil, 0, errInvalidAcl
		}
	}
	acl = make([]byte, aclHeaderSize)
	acl[0] = aclRevision
	n := 0
	for rest != "" {
		j := strings.IndexByte(rest, ')')
		if rest[0] != '(' || j < 0 {
			return nil, 0, errInvalidAcl
		}
		b, inSacl, code := parseAce(rest[1:j])
		if code != 0 {
			return nil, 0, code
		}
		if inSacl != sacl {
			return nil, 0, errInvalidAcl
		}
		if t := b[0]; t >= 5 && t <= 8 {
			acl[0] = aclRevisionDS
		}
		acl = append(acl, b...)
		n++
		rest = rest[j+1:]
	}
	if len(acl) > 0xFFFF {
		return nil, 0, errInvalidAcl
	}
	binary.LittleEndian.PutUint16(acl[2:], uint16(len(acl)))
	binary.LittleEndian.PutUint16(acl[4:], uint16(n))
	return acl, ctl, 0
}

// sdRelative assembles a self-relative security descriptor; a nil part is
// absent.
func sdRelative(ctl uint16, owner, group, sacl, dacl []byte) []byte {
	b := make([]byte, sdRelativeSize)
	b[0] = sdRevision
	binary.LittleEndian.PutUint16(b[2:], ctl|sdSelfRelative)
	for i, p := range [][]byte{owner, group, sacl, dacl} {
		if p != nil {
			binary.LittleEndian.PutUint32(b[4+4*i:], uint32(len(b)))
			b = append(b, p...)
			for len(b)%4 != 0 {
				b = append(b, 0)
			}
		}
	}
	return b
}

// parseSDDL converts a security descriptor string.
func parseSDDL(s string) ([]byte, uint32) {
	var owner, group, sacl, dacl []byte
	var ctl uint16
	s = strings.TrimSpace(s)
	seen := map[byte]bool{}
	for s != "" {
		if len(s) < 2 || s[1] != ':' {
			return nil, errInvalidParameter
		}
		kind := s[0] &^ 0x20
		if seen[kind] {
			return nil, errInvalidParameter
		}
		seen[kind] = true
		body := s[2:]
		// the part ends before the next "X:" outside parentheses
		end, depth := len(body), 0
		for i := 0; i < len(body); i++ {
			switch body[i] {
			case '(':
				depth++
			case ')':
				depth--
			case ':':
				if depth == 0 && i > 0 && strings.IndexByte("OGDSogds", body[i-1]) >= 0 {
					end = i - 1
				}
			}
			if end < len(body) {
				break
			}
		}
		part := strings.ReplaceAll(body[:end], " ", "")
		s = body[end:]
		switch kind {
		case 'O', 'G':
			id, ok := parseSid(part)
			if !ok {
				return nil, errInvalidSid
			}
			if kind == 'O' {
				owner = id.bytes()
			} else {
				group = id.bytes()
			}
		case 'D', 'S':
			acl, c, code := parseAcl(part, kind == 'S')
			if code != 0 {
				return nil, code
			}
			if kind == 'D' {
				dacl = acl
				ctl |= sdDaclPresent | c
			} else {
				sacl = acl
				ctl |= 0x10 | c<<1 // the SACL bits follow the DACL bits
			}
		default:
			return nil, errInvalidParameter
		}
	}
	return sdRelative(ctl, owner, group, sacl, dacl), 0
}

// sidAlias is the SDDL abbreviation of s, or its string form.
func sidAlias(s sid) string {
	best := ""
	for a, v := range sddlSidAliases {
		if v.equal(s) && (best == "" || a < best) {
			best = a
		}
	}
	if best != "" {
		return best
	}
	return s.String()
}

func formatTokens(v uint32, names []sddlName) (string, bool) {
	var b strings.Builder
	for _, n := range names {
		if n.bits != 0 && v&n.bits == n.bits {
			b.WriteString(n.name)
			v &^= n.bits
		}
	}
	return b.String(), v == 0
}

// formatAce formats the ACE bytes b.
func formatAce(b []byte) (string, bool) {
	if len(b) < 8 {
		return "", false
	}
	typ := ""
	for _, t := range sddlAceTypes {
		if t.bits == uint32(b[0]) {
			typ = t.name
		}
	}
	if typ == "" {
		return "", false
	}
	flags, _ := formatTokens(uint32(b[1]), sddlAceFlags)
	mask := binary.LittleEndian.Uint32(b[4:])
	names := sddlRights
	if b[0] == aceLabelType {
		names = sddlLabelRights
	}
	rights := ""
	for _, n := range names { // one name that stands for the whole mask
		if n.bits == mask {
			rights = n.name
			break
		}
	}
	if rights == "" {
		basic := names
		if b[0] != aceLabelType {
			basic = sddlRights[8:]
		}
		var ok bool
		if rights, ok = formatTokens(mask, basic); !ok {
			rights = fmt.Sprintf("%#x", mask)
		}
	}
	rest, obj, inh := b[8:], "", ""
	if b[0] >= 5 && b[0] <= 8 {
		if len(rest) < 4 {
			return "", false
		}
		of := binary.LittleEndian.Uint32(rest)
		rest = rest[4:]
		guid := func() string {
			if len(rest) < 16 {
				return ""
			}
			g := strings.ToLower(strings.Trim(guidString(rest[:16]), "{}"))
			rest = rest[16:]
			return g
		}
		if of&1 != 0 {
			obj = guid()
		}
		if of&2 != 0 {
			inh = guid()
		}
	}
	s, ok := sidFromBytes(rest)
	if !ok {
		return "", false
	}
	return "(" + strings.Join([]string{typ, flags, rights, obj, inh, sidAlias(s)}, ";") + ")", true
}

func sidFromBytes(b []byte) (sid, bool) {
	if len(b) < 8 || b[0] != sidRevision || b[1] > sidMaxSubAuth || len(b) < 8+4*int(b[1]) {
		return sid{}, false
	}
	var s sid
	for _, c := range b[2:8] {
		s.auth = s.auth<<8 | uint64(c)
	}
	for i := range int(b[1]) {
		s.subs = append(s.subs, binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return s, true
}

func formatAcl(acl []byte, ctl uint16) (string, bool) {
	var b strings.Builder
	if ctl&0x1000 != 0 {
		b.WriteString("P")
	}
	if ctl&0x100 != 0 {
		b.WriteString("AR")
	}
	if ctl&0x400 != 0 {
		b.WriteString("AI")
	}
	if acl == nil {
		return "NO_ACCESS_CONTROL", true
	}
	n := int(binary.LittleEndian.Uint16(acl[4:]))
	off := aclHeaderSize
	for range n {
		if off+4 > len(acl) {
			return "", false
		}
		size := int(binary.LittleEndian.Uint16(acl[off+2:]))
		if size < 4 || off+size > len(acl) {
			return "", false
		}
		s, ok := formatAce(acl[off : off+size])
		if !ok {
			return "", false
		}
		b.WriteString(s)
		off += size
	}
	return b.String(), true
}

// formatSDDL formats the requested parts of the descriptor at p.
func (e *Emu) formatSDDL(p uint64, info uint32) (string, uint32) {
	var b strings.Builder
	ctl := e.Mem.R16(p + 2)
	for i, pre := range []string{"O:", "G:"} {
		if a := e.sdPart(p, i); info&(1<<i) != 0 && a != 0 {
			s, ok := e.readSid(a)
			if !ok {
				return "", errInvalidSid
			}
			b.WriteString(pre + sidAlias(s))
		}
	}
	acl := func(pre string, part int, c uint16) bool {
		raw, ok := e.readAcl(e.sdPart(p, part))
		if !ok {
			return false
		}
		s, ok := formatAcl(raw, c)
		b.WriteString(pre + s)
		return ok
	}
	if info&daclSecInfo != 0 && ctl&sdDaclPresent != 0 && !acl("D:", 3, ctl) {
		return "", errInvalidAcl
	}
	if info&(saclSecInfo|0x10) != 0 && ctl&0x10 != 0 && !acl("S:", 2, ctl>>1) {
		return "", errInvalidAcl
	}
	return b.String(), 0
}

// sdParts returns the bytes of the four parts of the descriptor at p.
func (e *Emu) sdParts(p uint64) (parts [4][]byte, code uint32) {
	for i := range parts {
		a := e.sdPart(p, i)
		if a == 0 {
			continue
		}
		if i < 2 {
			s, ok := e.readSid(a)
			if !ok {
				return parts, errInvalidSid
			}
			parts[i] = s.bytes()
			continue
		}
		raw, ok := e.readAcl(a)
		if !ok {
			return parts, errInvalidAcl
		}
		parts[i] = raw
	}
	return parts, 0
}

func init() {
	a := dAdv
	for alias, s := range map[string]sid{
		"AN": newSid(5, 7), "RC": newSid(5, 12), "SU": newSid(5, 6), "NU": newSid(5, 2), "ED": newSid(5, 9), "PS": newSid(5, 10),
		"RD": newSid(5, 32, 555), "NO": newSid(5, 32, 556), "AO": newSid(5, 32, 548), "SO": newSid(5, 32, 549),
		"PO": newSid(5, 32, 550), "BO": newSid(5, 32, 551), "RE": newSid(5, 32, 552), "RU": newSid(5, 32, 554),
		"MU": newSid(5, 32, 558), "LU": newSid(5, 32, 559), "IS": newSid(5, 32, 568), "CY": newSid(5, 32, 569),
		"ER": newSid(5, 32, 573), "AC": newSid(15, 2, 1), "OW": newSid(3, 4), "WR": newSid(5, 33),
		"LA": machineSid(500), "LG": machineSid(501),
	} {
		sddlSidAliases[alias] = s
	}

	reg(a, "CreateWellKnownSid", func(e *Emu) uint64 {
		typ, dom, out, pn := e.Arg32(0), e.Arg(1), e.Arg(2), e.Arg(3)
		if pn == 0 {
			return e.fail(errInvalidParameter)
		}
		s, ok := wellKnownSids[typ]
		if rid, rel := wellKnownRids[typ]; rel {
			d, valid := e.readSid(dom)
			if dom == 0 || !valid || len(d.subs) >= sidMaxSubAuth {
				return e.fail(errInvalidParameter)
			}
			s, ok = newSid(d.auth, append(append([]uint32{}, d.subs...), rid)...), true
		}
		if !ok {
			return e.fail(errInvalidParameter)
		}
		n := e.Mem.R32(pn)
		e.Mem.W32(pn, uint32(s.size()))
		if n < uint32(s.size()) || out == 0 {
			return e.fail(errInsufficientBuf)
		}
		e.Mem.Write(out, s.bytes())
		return 1
	})
	reg(a, "IsWellKnownSid", func(e *Emu) uint64 {
		s, ok := e.readSid(e.Arg(0))
		if !ok {
			return 0
		}
		if w, ok := wellKnownSids[e.Arg32(1)]; ok {
			return b2u(s.equal(w))
		}
		if rid, ok := wellKnownRids[e.Arg32(1)]; ok {
			return b2u(s.auth == 5 && len(s.subs) == 5 && s.subs[0] == 21 && s.subs[4] == rid)
		}
		return 0
	})
	regAW(a, "ConvertStringSecurityDescriptorToSecurityDescriptor", func(e *Emu, w bool) uint64 {
		if e.Arg(0) == 0 || e.Arg(2) == 0 {
			return e.fail(errInvalidParameter)
		}
		if e.Arg32(1) != 1 { // SDDL_REVISION_1
			return e.fail(errUnknownRev)
		}
		sd, code := parseSDDL(e.strArg(0, w))
		if code != 0 {
			return e.fail(code)
		}
		p := e.heapAllocRaw(uint64(len(sd)))
		e.Mem.Write(p, sd)
		e.Mem.W64(e.Arg(2), p)
		if e.Arg(3) != 0 {
			e.Mem.W32(e.Arg(3), uint32(len(sd)))
		}
		return 1
	})
	regAW(a, "ConvertSecurityDescriptorToStringSecurityDescriptor", func(e *Emu, w bool) uint64 {
		p, out := e.Arg(0), e.Arg(3)
		if !e.sdReadable(p) {
			return 0
		}
		if out == 0 {
			return e.fail(errInvalidParameter)
		}
		if e.Arg32(1) != 1 {
			return e.fail(errUnknownRev)
		}
		s, code := e.formatSDDL(p, e.Arg32(2))
		if code != 0 {
			return e.fail(code)
		}
		n := strLen(s, w) + 1
		b := e.heapAlloc(uint64(charSize(w, n)), true)
		e.writeStr(w, b, s)
		e.Mem.W64(out, b)
		if e.Arg(4) != 0 {
			e.Mem.W32(e.Arg(4), n)
		}
		return 1
	})
	getSid := func(part int, flag uint16) Fn {
		return func(e *Emu) uint64 {
			p := e.Arg(0)
			if !e.sdReadable(p) {
				return 0
			}
			e.Mem.W64(e.Arg(1), e.sdPart(p, part))
			e.Mem.W32(e.Arg(2), uint32(b2u(e.Mem.R16(p+2)&flag != 0)))
			return 1
		}
	}
	reg(a, "GetSecurityDescriptorOwner", getSid(0, sdOwnerDefaulted))
	reg(a, "GetSecurityDescriptorGroup", getSid(1, sdGroupDefaulted))
	reg(a, "GetSecurityDescriptorSacl", func(e *Emu) uint64 {
		p := e.Arg(0)
		if !e.sdReadable(p) {
			return 0
		}
		ctl := e.Mem.R16(p + 2)
		e.Mem.W32(e.Arg(1), uint32(b2u(ctl&0x10 != 0)))
		if ctl&0x10 != 0 {
			e.Mem.W64(e.Arg(2), e.sdPart(p, 2))
			e.Mem.W32(e.Arg(3), uint32(b2u(ctl&0x20 != 0)))
		}
		return 1
	})
	reg(a, "GetSecurityDescriptorControl", func(e *Emu) uint64 {
		p := e.Arg(0)
		if !e.sdReadable(p) {
			return 0
		}
		e.Mem.W16(e.Arg(1), e.Mem.R16(p+2))
		e.Mem.W32(e.Arg(2), sdRevision)
		return 1
	})
	reg(a, "GetSecurityDescriptorLength", func(e *Emu) uint64 {
		p := e.Arg(0)
		if !e.sdReadable(p) {
			return 0
		}
		parts, code := e.sdParts(p)
		if code != 0 {
			return 0
		}
		n := sdSize
		if e.Mem.R16(p+2)&sdSelfRelative != 0 {
			n = sdRelativeSize
		}
		for _, b := range parts {
			n += (len(b) + 3) &^ 3
		}
		return uint64(n)
	})
	reg(a, "MakeSelfRelativeSD", func(e *Emu) uint64 {
		p, out, pn := e.Arg(0), e.Arg(1), e.Arg(2)
		if !e.sdReadable(p) {
			return 0
		}
		ctl := e.Mem.R16(p + 2)
		if ctl&sdSelfRelative != 0 {
			return e.fail(1361) // ERROR_BAD_DESCRIPTOR_FORMAT
		}
		parts, code := e.sdParts(p)
		if code != 0 {
			return e.fail(code)
		}
		sd := sdRelative(ctl, parts[0], parts[1], parts[2], parts[3])
		n := e.Mem.R32(pn)
		e.Mem.W32(pn, uint32(len(sd)))
		if n < uint32(len(sd)) {
			return e.fail(errInsufficientBuf)
		}
		e.Mem.Write(out, sd)
		return 1
	})
	reg(a, "MakeAbsoluteSD", func(e *Emu) uint64 {
		// (self, abs, *nabs, dacl, *n, sacl, *n, owner, *n, group, *n)
		p := e.Arg(0)
		if !e.sdReadable(p) {
			return 0
		}
		ctl := e.Mem.R16(p + 2)
		if ctl&sdSelfRelative == 0 {
			return e.fail(1361)
		}
		parts, code := e.sdParts(p)
		if code != 0 {
			return e.fail(code)
		}
		need := func(pn uint64, n int) bool {
			have := e.Mem.R32(pn)
			e.Mem.W32(pn, uint32(n))
			return have >= uint32(n)
		}
		ok := need(e.Arg(2), sdSize)
		bufs := [4]uint64{e.Arg(7), e.Arg(9), e.Arg(5), e.Arg(3)} // owner, group, sacl, dacl
		for i, pn := range [4]uint64{e.Arg(8), e.Arg(10), e.Arg(6), e.Arg(4)} {
			ok = need(pn, len(parts[i])) && ok
		}
		if !ok {
			return e.fail(errInsufficientBuf)
		}
		abs := e.Arg(1)
		e.Mem.Fill(abs, 0, sdSize)
		e.Mem.W8(abs, sdRevision)
		e.Mem.W16(abs+2, ctl&^sdSelfRelative)
		for i, b := range parts {
			if b != nil {
				e.Mem.Write(bufs[i], b)
				e.Mem.W64(abs+8+8*uint64(i), bufs[i])
			}
		}
		return 1
	})
	regAW(a, "GetFileSecurity", func(e *Emu, w bool) uint64 {
		name, info, buf, n, pn := e.strArg(0, w), e.Arg32(1), e.Arg(2), e.Arg32(3), e.Arg(4)
		h := e.fs.toHost(name)
		if _, err := os.Stat(h); err != nil {
			return e.fail(winErrPath(err, h))
		}
		tmp := e.heapAlloc(8, true)
		defer e.heap.freeBlock(tmp)
		if code := e.objectSecurity(seFileObj, info, 0, 0, 0, 0, tmp); code != 0 {
			return e.fail(uint32(code))
		}
		sd := e.Mem.R64(tmp)
		defer e.heap.freeBlock(sd)
		size, _ := e.heap.size(sd)
		parts, _ := e.sdParts(sd)
		total := uint64(sdRelativeSize)
		for _, b := range parts {
			total += uint64(len(b))
		}
		total = min(total, size)
		e.Mem.W32(pn, uint32(total))
		if uint64(n) < total {
			return e.fail(errInsufficientBuf)
		}
		e.Mem.Write(buf, e.Mem.ReadBytes(sd, int(total)))
		return 1
	})
}
