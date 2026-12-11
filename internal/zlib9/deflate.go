// Package zlib9 compresses as zlib 1.3.1 does at level 9, to the byte: what Python's
// gzip.compress(data, 9, mtime=0) and zlib.compress(data, 9, wbits=-15) make.
//
// k15's tools/pack.py stores a file's gzip form as Python makes it, and an image has to be
// the same bytes whoever packs it. Go's compress/flate finds other matches and builds other
// trees, so this is zlib's own algorithm (deflate.c: deflate_slow, longest_match,
// fill_window; trees.c), for the one configuration Python uses: windowBits 15, memLevel 8,
// the default strategy, all the input at once and Z_FINISH. The names follow zlib's.
package zlib9

import (
	"context"
	"encoding/binary"
	"hash/crc32"
)

const (
	minMatch     = 3
	maxMatch     = 258
	wBits        = 15
	wSize        = 1 << wBits
	wMask        = wSize - 1
	hashBits     = 8 + 7 // memLevel + 7
	hashSize     = 1 << hashBits
	hashMask     = hashSize - 1
	hashShift    = (hashBits + minMatch - 1) / minMatch
	minLookahead = maxMatch + minMatch + 1
	maxDist      = wSize - minLookahead
	windowSize   = 2 * wSize
	winInit      = maxMatch
	litBufsize   = 1 << (8 + 6) // memLevel + 6
	symEnd       = litBufsize - 1
	tooFar       = 4096

	// level 9: configuration_table[9]
	goodMatch = 32
	maxLazy   = 258
	niceMatch = 258
	maxChain  = 4096
)

type sym struct {
	dist uint16 // 0: a literal
	lc   uint8  // the literal, or the match's length - minMatch
}

type state struct {
	in []byte

	window [windowSize]byte
	prev   [wSize]uint16
	head   [hashSize]uint16
	insH   uint32

	strstart, lookahead, insert int
	matchStart, prevMatch       int
	matchLength, prevLength     int
	matchAvailable              bool
	blockStart                  int
	highWater                   int

	trees
	syms []sym

	out    []byte
	bitBuf uint64
	bitCnt uint

	stop func() bool // asked at every block: whether to give up
}

// stopped: what flushBlock panics with when stop says so (Deflate recovers it)
type stopped struct{}

// Deflate: a raw deflate stream of data (zlib's deflateInit2(9, Z_DEFLATED, -15, 8,
// Z_DEFAULT_STRATEGY), then deflate(Z_FINISH) with all of data).
func Deflate(data []byte) []byte {
	out, _ := deflate(data, nil)
	return out
}

// deflate: Deflate, given up (nil, false) where stop says so (it is asked at every block)
func deflate(data []byte, stop func() bool) (out []byte, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(stopped); !is {
				panic(r)
			}
			out, ok = nil, false
		}
	}()
	s := &state{in: data, stop: stop}
	s.matchLength, s.prevLength = minMatch-1, minMatch-1
	s.syms = make([]sym, 0, symEnd)
	s.out = make([]byte, 0, len(data)/2+64)
	s.trInit()
	s.deflateSlow()
	return s.out, true
}

// Gzip: what Python 3.14's gzip.compress(data, compresslevel=9, mtime=0) returns: zlib's
// gzip header with its mtime set to 0 and its OS byte to 255, the stream, CRC-32 and length.
func Gzip(data []byte) []byte {
	out, _ := GzipContext(context.Background(), data)
	return out
}

// GzipContext: Gzip, given up (with ctx's error) when ctx is done
func GzipContext(ctx context.Context, data []byte) ([]byte, error) {
	stream, ok := deflate(data, func() bool { return ctx.Err() != nil })
	if !ok {
		return nil, ctx.Err()
	}
	out := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 255} // (2: zlib's "extra flags" at level 9)
	out = append(out, stream...)
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(data))
	return binary.LittleEndian.AppendUint32(out, uint32(len(data))), nil
}

func (s *state) updateHash(c byte) {
	s.insH = ((s.insH << hashShift) ^ uint32(c)) & hashMask
}

// insertString: the string at str into the hash table; what the head of its chain was
func (s *state) insertString(str int) int {
	s.updateHash(s.window[str+minMatch-1])
	h := s.head[s.insH]
	s.prev[str&wMask] = h
	s.head[s.insH] = uint16(str)
	return int(h)
}

func (s *state) slideHash() {
	for i, m := range s.head {
		if m >= wSize {
			s.head[i] = m - wSize
		} else {
			s.head[i] = 0
		}
	}
	for i, m := range s.prev {
		if m >= wSize {
			s.prev[i] = m - wSize
		} else {
			s.prev[i] = 0
		}
	}
}

// fillWindow: zlib's fill_window, with the input all there
func (s *state) fillWindow() {
	for {
		more := windowSize - s.lookahead - s.strstart
		if s.strstart >= wSize+maxDist {
			copy(s.window[:wSize-more], s.window[wSize:2*wSize-more])
			s.matchStart -= wSize
			s.strstart -= wSize
			s.blockStart -= wSize
			if s.insert > s.strstart {
				s.insert = s.strstart
			}
			s.slideHash()
			more += wSize
		}
		if len(s.in) == 0 {
			break
		}
		at := s.strstart + s.lookahead
		n := copy(s.window[at:at+more], s.in)
		s.in = s.in[n:]
		s.lookahead += n

		if s.lookahead+s.insert >= minMatch {
			str := s.strstart - s.insert
			s.insH = uint32(s.window[str])
			s.updateHash(s.window[str+1])
			for s.insert > 0 {
				s.updateHash(s.window[str+minMatch-1])
				s.prev[str&wMask] = s.head[s.insH]
				s.head[s.insH] = uint16(str)
				str++
				s.insert--
				if s.lookahead+s.insert < minMatch {
					break
				}
			}
		}
		if !(s.lookahead < minLookahead && len(s.in) != 0) {
			break
		}
	}

	// zero what lies beyond the input, as far as longest_match may look
	if s.highWater < windowSize {
		curr := s.strstart + s.lookahead
		if s.highWater < curr {
			init := min(windowSize-curr, winInit)
			clear(s.window[curr : curr+init])
			s.highWater = curr + init
		} else if s.highWater < curr+winInit {
			init := min(curr+winInit-s.highWater, windowSize-s.highWater)
			clear(s.window[s.highWater : s.highWater+init])
			s.highWater += init
		}
	}
}

// longestMatch: zlib's longest_match (the portable version: it compares a byte at a
// time, eight to a round, and takes the third byte as equal where the first two and the
// hash are)
func (s *state) longestMatch(curMatch int) int {
	chainLength := maxChain
	scan := s.strstart
	bestLen := s.prevLength
	nice := niceMatch
	limit := 0
	if s.strstart > maxDist {
		limit = s.strstart - maxDist
	}
	strend := s.strstart + maxMatch
	w := &s.window
	scanEnd1 := w[scan+bestLen-1]
	scanEnd := w[scan+bestLen]

	if s.prevLength >= goodMatch {
		chainLength >>= 2
	}
	if nice > s.lookahead {
		nice = s.lookahead
	}
	for {
		match := curMatch
		if w[match+bestLen] == scanEnd && w[match+bestLen-1] == scanEnd1 &&
			w[match] == w[scan] && w[match+1] == w[scan+1] {
			sp, mp := scan+2, match+2
			for {
				same := true
				for k := 0; k < 8; k++ {
					sp++
					mp++
					if w[sp] != w[mp] {
						same = false
						break
					}
				}
				if !same || sp >= strend {
					break
				}
			}
			l := maxMatch - (strend - sp)
			if l > bestLen {
				s.matchStart = curMatch
				bestLen = l
				if l >= nice {
					break
				}
				scanEnd1 = w[scan+bestLen-1]
				scanEnd = w[scan+bestLen]
			}
		}
		curMatch = int(s.prev[curMatch&wMask])
		if curMatch <= limit {
			break
		}
		chainLength--
		if chainLength == 0 {
			break
		}
	}
	if bestLen <= s.lookahead {
		return bestLen
	}
	return s.lookahead
}

// deflateSlow: zlib's deflate_slow with Z_FINISH, to the end
func (s *state) deflateSlow() {
	for {
		if s.lookahead < minLookahead {
			s.fillWindow()
			if s.lookahead == 0 {
				break
			}
		}
		hashHead := 0
		if s.lookahead >= minMatch {
			hashHead = s.insertString(s.strstart)
		}
		s.prevLength, s.prevMatch = s.matchLength, s.matchStart
		s.matchLength = minMatch - 1

		if hashHead != 0 && s.prevLength < maxLazy && s.strstart-hashHead <= maxDist {
			s.matchLength = s.longestMatch(hashHead)
			if s.matchLength <= 5 && s.matchLength == minMatch && s.strstart-s.matchStart > tooFar {
				s.matchLength = minMatch - 1
			}
		}
		switch {
		case s.prevLength >= minMatch && s.matchLength <= s.prevLength:
			maxInsert := s.strstart + s.lookahead - minMatch
			bflush := s.tallyDist(s.strstart-1-s.prevMatch, s.prevLength-minMatch)
			s.lookahead -= s.prevLength - 1
			s.prevLength -= 2
			for {
				s.strstart++
				if s.strstart <= maxInsert {
					s.insertString(s.strstart)
				}
				s.prevLength--
				if s.prevLength == 0 {
					break
				}
			}
			s.matchAvailable = false
			s.matchLength = minMatch - 1
			s.strstart++
			if bflush {
				s.flushBlock(false)
			}
		case s.matchAvailable:
			if s.tallyLit(s.window[s.strstart-1]) {
				s.flushBlock(false)
			}
			s.strstart++
			s.lookahead--
		default:
			s.matchAvailable = true
			s.strstart++
			s.lookahead--
		}
	}
	if s.matchAvailable {
		s.tallyLit(s.window[s.strstart-1])
		s.matchAvailable = false
	}
	s.insert = min(s.strstart, minMatch-1)
	s.flushBlock(true)
}

// flushBlock: FLUSH_BLOCK_ONLY
func (s *state) flushBlock(last bool) {
	if s.stop != nil && s.stop() {
		panic(stopped{})
	}
	var buf []byte
	if s.blockStart >= 0 {
		buf = s.window[s.blockStart:]
	}
	s.trFlushBlock(buf, s.strstart-s.blockStart, last)
	s.blockStart = s.strstart
}

func (s *state) tallyLit(c byte) bool {
	s.syms = append(s.syms, sym{0, c})
	s.dynLtree[c].fc++
	return len(s.syms) == symEnd
}

func (s *state) tallyDist(dist, length int) bool {
	s.syms = append(s.syms, sym{uint16(dist), uint8(length)})
	dist--
	s.dynLtree[int(lengthCode[uint8(length)])+literals+1].fc++
	s.dynDtree[dCode(dist)].fc++
	return len(s.syms) == symEnd
}

// the bits, least significant first, as zlib's send_bits and put_short leave them
func (s *state) sendBits(v uint32, n int) {
	s.bitBuf |= uint64(v) << s.bitCnt
	s.bitCnt += uint(n)
	for s.bitCnt >= 8 {
		s.out = append(s.out, byte(s.bitBuf))
		s.bitBuf >>= 8
		s.bitCnt -= 8
	}
}

func (s *state) windup() {
	if s.bitCnt > 0 {
		s.out = append(s.out, byte(s.bitBuf))
	}
	s.bitBuf, s.bitCnt = 0, 0
}
