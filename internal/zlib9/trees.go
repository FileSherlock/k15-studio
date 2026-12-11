package zlib9

// zlib's trees.c: the Huffman trees of a block, which kind of block it is, and its bits.

const (
	literals    = 256
	lengthCodes = 29
	lCodes      = literals + 1 + lengthCodes
	dCodes      = 30
	blCodes     = 19
	heapSize    = 2*lCodes + 1
	maxBits     = 15
	maxBlBits   = 7
	endBlock    = 256
	rep3to6     = 16
	repz3to10   = 17
	repz11to138 = 18
)

var (
	extraLbits  = [lengthCodes]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	extraDbits  = [dCodes]int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	extraBlbits = [blCodes]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7}
	blOrder     = [blCodes]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

	staticLtree [lCodes + 2]ctData
	staticDtree [dCodes]ctData
	distCode    [512]uint8
	lengthCode  [256]uint8
	baseLength  [lengthCodes]int
	baseDist    [dCodes]int

	staticLDesc  = staticDesc{staticLtree[:], extraLbits[:], literals + 1, lCodes, maxBits}
	staticDDesc  = staticDesc{staticDtree[:], extraDbits[:], 0, dCodes, maxBits}
	staticBlDesc = staticDesc{nil, extraBlbits[:], 0, blCodes, maxBlBits}
)

// ctData: a tree's node; fc is its frequency or its code, dl its father or its length
type ctData struct{ fc, dl uint16 }

type staticDesc struct {
	tree      []ctData
	extra     []int
	extraBase int
	elems     int
	maxLength int
}

type treeDesc struct {
	dyn     []ctData
	maxCode int
	stat    *staticDesc
}

type trees struct {
	dynLtree [heapSize]ctData
	dynDtree [2*dCodes + 1]ctData
	blTree   [2*blCodes + 1]ctData

	lDesc, dDesc, blDesc treeDesc

	blCount          [maxBits + 1]uint16
	heap             [2*lCodes + 1]int
	heapLen, heapMax int
	depth            [2*lCodes + 1]uint8

	optLen, staticLen uint64 // (unsigned long, as zlib's: it wraps where zlib's does)
}

// tr_static_init
func init() {
	length, code := 0, 0
	for code = 0; code < lengthCodes-1; code++ {
		baseLength[code] = length
		for n := 0; n < 1<<extraLbits[code]; n++ {
			lengthCode[length] = uint8(code)
			length++
		}
	}
	lengthCode[length-1] = uint8(code) // (length 258: code 285, not 284 and 5 bits)
	dist := 0
	for code = 0; code < 16; code++ {
		baseDist[code] = dist
		for n := 0; n < 1<<extraDbits[code]; n++ {
			distCode[dist] = uint8(code)
			dist++
		}
	}
	dist >>= 7
	for ; code < dCodes; code++ {
		baseDist[code] = dist << 7
		for n := 0; n < 1<<(extraDbits[code]-7); n++ {
			distCode[256+dist] = uint8(code)
			dist++
		}
	}
	var count [maxBits + 1]uint16
	for n := range staticLtree {
		l := 8
		switch {
		case n <= 143:
		case n <= 255:
			l = 9
		case n <= 279:
			l = 7
		}
		staticLtree[n].dl = uint16(l)
		count[l]++
	}
	genCodes(staticLtree[:], lCodes+1, &count)
	for n := range staticDtree {
		staticDtree[n] = ctData{uint16(biReverse(n, 5)), 5}
	}
}

func dCode(dist int) int {
	if dist < 256 {
		return int(distCode[dist])
	}
	return int(distCode[256+dist>>7])
}

func biReverse(code, n int) int {
	res := 0
	for ; n > 0; n-- {
		res = res<<1 | code&1
		code >>= 1
	}
	return res
}

func genCodes(tree []ctData, maxCode int, count *[maxBits + 1]uint16) {
	var next [maxBits + 1]uint16
	code := uint32(0)
	for bits := 1; bits <= maxBits; bits++ {
		code = (code + uint32(count[bits-1])) << 1
		next[bits] = uint16(code)
	}
	for n := 0; n <= maxCode; n++ {
		l := int(tree[n].dl)
		if l == 0 {
			continue
		}
		tree[n].fc = uint16(biReverse(int(next[l]), l))
		next[l]++
	}
}

func (s *state) trInit() {
	s.lDesc = treeDesc{dyn: s.dynLtree[:], stat: &staticLDesc}
	s.dDesc = treeDesc{dyn: s.dynDtree[:], stat: &staticDDesc}
	s.blDesc = treeDesc{dyn: s.blTree[:], stat: &staticBlDesc}
	s.initBlock()
}

func (s *state) initBlock() {
	for n := 0; n < lCodes; n++ {
		s.dynLtree[n].fc = 0
	}
	for n := 0; n < dCodes; n++ {
		s.dynDtree[n].fc = 0
	}
	for n := 0; n < blCodes; n++ {
		s.blTree[n].fc = 0
	}
	s.dynLtree[endBlock].fc = 1
	s.optLen, s.staticLen = 0, 0
	s.syms = s.syms[:0]
}

func (s *state) smaller(tree []ctData, n, m int) bool {
	return tree[n].fc < tree[m].fc || tree[n].fc == tree[m].fc && s.depth[n] <= s.depth[m]
}

func (s *state) pqdownheap(tree []ctData, k int) {
	v := s.heap[k]
	j := k << 1
	for j <= s.heapLen {
		if j < s.heapLen && s.smaller(tree, s.heap[j+1], s.heap[j]) {
			j++
		}
		if s.smaller(tree, v, s.heap[j]) {
			break
		}
		s.heap[k] = s.heap[j]
		k = j
		j <<= 1
	}
	s.heap[k] = v
}

func (s *state) genBitlen(desc *treeDesc) {
	tree, maxCode := desc.dyn, desc.maxCode
	stree, extra, base, maxLength := desc.stat.tree, desc.stat.extra, desc.stat.extraBase, desc.stat.maxLength
	overflow := 0
	clear(s.blCount[:])

	tree[s.heap[s.heapMax]].dl = 0 // the root
	h := s.heapMax + 1
	for ; h < heapSize; h++ {
		n := s.heap[h]
		bits := int(tree[tree[n].dl].dl) + 1
		if bits > maxLength {
			bits = maxLength
			overflow++
		}
		tree[n].dl = uint16(bits)
		if n > maxCode {
			continue
		}
		s.blCount[bits]++
		xbits := 0
		if n >= base {
			xbits = extra[n-base]
		}
		f := uint64(tree[n].fc)
		s.optLen += f * uint64(bits+xbits)
		if stree != nil {
			s.staticLen += f * uint64(int(stree[n].dl)+xbits)
		}
	}
	if overflow == 0 {
		return
	}
	for {
		bits := maxLength - 1
		for s.blCount[bits] == 0 {
			bits--
		}
		s.blCount[bits]--
		s.blCount[bits+1] += 2
		s.blCount[maxLength]--
		overflow -= 2
		if overflow <= 0 {
			break
		}
	}
	for bits := maxLength; bits != 0; bits-- {
		for n := int(s.blCount[bits]); n != 0; {
			h--
			m := s.heap[h]
			if m > maxCode {
				continue
			}
			if int(tree[m].dl) != bits {
				s.optLen += (uint64(bits) - uint64(tree[m].dl)) * uint64(tree[m].fc)
				tree[m].dl = uint16(bits)
			}
			n--
		}
	}
}

func (s *state) buildTree(desc *treeDesc) {
	tree, stree, elems := desc.dyn, desc.stat.tree, desc.stat.elems
	maxCode := -1
	s.heapLen, s.heapMax = 0, heapSize

	for n := 0; n < elems; n++ {
		if tree[n].fc != 0 {
			s.heapLen++
			s.heap[s.heapLen] = n
			maxCode = n
			s.depth[n] = 0
		} else {
			tree[n].dl = 0
		}
	}
	// (a code of two at least: one bit, even where there is one symbol, or none)
	for s.heapLen < 2 {
		node := 0
		if maxCode < 2 {
			maxCode++
			node = maxCode
		}
		s.heapLen++
		s.heap[s.heapLen] = node
		tree[node].fc = 1
		s.depth[node] = 0
		s.optLen--
		if stree != nil {
			s.staticLen -= uint64(stree[node].dl)
		}
	}
	desc.maxCode = maxCode

	for n := s.heapLen / 2; n >= 1; n-- {
		s.pqdownheap(tree, n)
	}
	node := elems
	for {
		n := s.heap[1]
		s.heap[1] = s.heap[s.heapLen]
		s.heapLen--
		s.pqdownheap(tree, 1)
		m := s.heap[1]

		s.heapMax--
		s.heap[s.heapMax] = n
		s.heapMax--
		s.heap[s.heapMax] = m

		tree[node].fc = tree[n].fc + tree[m].fc
		s.depth[node] = max(s.depth[n], s.depth[m]) + 1
		tree[n].dl, tree[m].dl = uint16(node), uint16(node)
		s.heap[1] = node
		node++
		s.pqdownheap(tree, 1)
		if s.heapLen < 2 {
			break
		}
	}
	s.heapMax--
	s.heap[s.heapMax] = s.heap[1]

	s.genBitlen(desc)
	genCodes(tree, maxCode, &s.blCount)
}

// scanTree and sendTree: a tree's lengths, as runs (the guard at maxCode + 1 stays for sendTree)
func (s *state) scanTree(tree []ctData, maxCode int) {
	prevlen, nextlen, count := -1, int(tree[0].dl), 0
	maxCount, minCount := 7, 4
	if nextlen == 0 {
		maxCount, minCount = 138, 3
	}
	tree[maxCode+1].dl = 0xffff
	for n := 0; n <= maxCode; n++ {
		curlen := nextlen
		nextlen = int(tree[n+1].dl)
		count++
		switch {
		case count < maxCount && curlen == nextlen:
			continue
		case count < minCount:
			s.blTree[curlen].fc += uint16(count)
		case curlen != 0:
			if curlen != prevlen {
				s.blTree[curlen].fc++
			}
			s.blTree[rep3to6].fc++
		case count <= 10:
			s.blTree[repz3to10].fc++
		default:
			s.blTree[repz11to138].fc++
		}
		count, prevlen = 0, curlen
		switch {
		case nextlen == 0:
			maxCount, minCount = 138, 3
		case curlen == nextlen:
			maxCount, minCount = 6, 3
		default:
			maxCount, minCount = 7, 4
		}
	}
}

func (s *state) sendTree(tree []ctData, maxCode int) {
	prevlen, nextlen, count := -1, int(tree[0].dl), 0
	maxCount, minCount := 7, 4
	if nextlen == 0 {
		maxCount, minCount = 138, 3
	}
	for n := 0; n <= maxCode; n++ {
		curlen := nextlen
		nextlen = int(tree[n+1].dl)
		count++
		switch {
		case count < maxCount && curlen == nextlen:
			continue
		case count < minCount:
			for ; count != 0; count-- {
				s.sendCode(curlen, s.blTree[:])
			}
		case curlen != 0:
			if curlen != prevlen {
				s.sendCode(curlen, s.blTree[:])
				count--
			}
			s.sendCode(rep3to6, s.blTree[:])
			s.sendBits(uint32(count-3), 2)
		case count <= 10:
			s.sendCode(repz3to10, s.blTree[:])
			s.sendBits(uint32(count-3), 3)
		default:
			s.sendCode(repz11to138, s.blTree[:])
			s.sendBits(uint32(count-11), 7)
		}
		count, prevlen = 0, curlen
		switch {
		case nextlen == 0:
			maxCount, minCount = 138, 3
		case curlen == nextlen:
			maxCount, minCount = 6, 3
		default:
			maxCount, minCount = 7, 4
		}
	}
}

func (s *state) buildBlTree() int {
	s.scanTree(s.dynLtree[:], s.lDesc.maxCode)
	s.scanTree(s.dynDtree[:], s.dDesc.maxCode)
	s.buildTree(&s.blDesc)
	maxBlindex := blCodes - 1
	for ; maxBlindex >= 3; maxBlindex-- {
		if s.blTree[blOrder[maxBlindex]].dl != 0 {
			break
		}
	}
	s.optLen += 3*(uint64(maxBlindex)+1) + 5 + 5 + 4
	return maxBlindex
}

func (s *state) sendAllTrees(lcodes, dcodes, blcodes int) {
	s.sendBits(uint32(lcodes-257), 5)
	s.sendBits(uint32(dcodes-1), 5)
	s.sendBits(uint32(blcodes-4), 4)
	for rank := 0; rank < blcodes; rank++ {
		s.sendBits(uint32(s.blTree[blOrder[rank]].dl), 3)
	}
	s.sendTree(s.dynLtree[:], lcodes-1)
	s.sendTree(s.dynDtree[:], dcodes-1)
}

func (s *state) sendCode(c int, tree []ctData) {
	s.sendBits(uint32(tree[c].fc), int(tree[c].dl))
}

func (s *state) compressBlock(ltree, dtree []ctData) {
	for _, y := range s.syms {
		if y.dist == 0 {
			s.sendCode(int(y.lc), ltree)
			continue
		}
		lc := int(y.lc)
		code := int(lengthCode[lc])
		s.sendCode(code+literals+1, ltree)
		if extra := extraLbits[code]; extra != 0 {
			s.sendBits(uint32(lc-baseLength[code]), extra)
		}
		dist := int(y.dist) - 1
		code = dCode(dist)
		s.sendCode(code, dtree)
		if extra := extraDbits[code]; extra != 0 {
			s.sendBits(uint32(dist-baseDist[code]), extra)
		}
	}
	s.sendCode(endBlock, ltree)
}

// trFlushBlock: _tr_flush_block (buf: nil where the block's start has left the window)
func (s *state) trFlushBlock(buf []byte, storedLen int, last bool) {
	s.buildTree(&s.lDesc)
	s.buildTree(&s.dDesc)
	maxBlindex := s.buildBlTree()

	optLenb := (s.optLen + 3 + 7) >> 3
	staticLenb := (s.staticLen + 3 + 7) >> 3
	if staticLenb <= optLenb {
		optLenb = staticLenb
	}
	fin := uint32(0)
	if last {
		fin = 1
	}
	switch {
	case uint64(storedLen)+4 <= optLenb && buf != nil:
		s.sendBits(0<<1+fin, 3)
		s.windup()
		n := uint16(storedLen)
		s.out = append(s.out, byte(n), byte(n>>8), byte(^n), byte(^n>>8))
		s.out = append(s.out, buf[:storedLen]...)
	case staticLenb == optLenb:
		s.sendBits(1<<1+fin, 3)
		s.compressBlock(staticLtree[:], staticDtree[:])
	default:
		s.sendBits(2<<1+fin, 3)
		s.sendAllTrees(s.lDesc.maxCode+1, s.dDesc.maxCode+1, maxBlindex+1)
		s.compressBlock(s.dynLtree[:], s.dynDtree[:])
	}
	s.initBlock()
	if last {
		s.windup()
	}
}
