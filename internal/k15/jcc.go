package k15

import (
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// JCC: k15's tools/jcc.py LISTING ROUTINE...: the jumps of these routines that cross or end
// on a 32-byte boundary (a loop with one is decoded again on every turn on the cloud's Intel
// processors). The build only says so; HOT in k15's Makefile names the routines.
var HOT = strings.Fields("shablk xdh:loops cswap comb select vm fas fmul fsqr fmul1 inv seal:loops ks64 gh1 aeskey aes4")

var (
	fuseRe   = regexp.MustCompile(`^(?:3[89AB]|8[0135]|8[45]|A[89]|F[67]|4[0-9A-F](?:3[89AB]|8[0135]|8[45]|F[67]|FF)|FF|0[0-3]|2[0-389AB])`)
	lineRe   = regexp.MustCompile(`^\s*\d+\s+([0-9A-F]{8})\s+([0-9A-F\[\]\(\)]+)-?\s+(?:<\d+>\s*)?(.*)`)
	labelRe  = regexp.MustCompile(`^\s*\d+\s+(?:[0-9A-F]{8}\s+\S+\s+)?(?:<\d+>\s*)?([A-Za-z_]\w*):`)
	notHexRe = regexp.MustCompile(`[^0-9A-F]`)
)

type jump struct {
	start, end int
	to         int // -1: not known
	src        string
}

type routine struct {
	at    int
	jumps []jump
}

func isJump(b []byte) bool {
	switch {
	case len(b) == 0:
		return false
	case b[0] == 0xE8 || b[0] == 0xE9 || b[0] == 0xEB || b[0] == 0xC3 || 0x70 <= b[0] && b[0] <= 0x7F || 0xE0 <= b[0] && b[0] <= 0xE3:
		return true
	case b[0] == 0x0F && len(b) > 1 && 0x80 <= b[1] && b[1] <= 0x8F:
		return true
	case b[0] == 0xFF && len(b) > 1 && ((b[1]>>3)&7 == 2 || (b[1]>>3)&7 == 4):
		return true
	}
	return false
}

func goesTo(b []byte, after int) int {
	s8 := func(x byte) int { return int(int8(x)) }
	s32 := func(x []byte) int {
		return int(int32(uint32(x[0]) | uint32(x[1])<<8 | uint32(x[2])<<16 | uint32(x[3])<<24))
	}
	switch {
	case b[0] == 0xEB || 0x70 <= b[0] && b[0] <= 0x7F || 0xE0 <= b[0] && b[0] <= 0xE3:
		if len(b) < 2 {
			return after // (int.from_bytes of nothing is 0)
		}
		return after + s8(b[1])
	case b[0] == 0xE9 && len(b) == 5:
		return after + s32(b[1:5])
	case b[0] == 0x0F && len(b) == 6:
		return after + s32(b[2:6])
	}
	return -1
}

func routines(lst string) (map[string]*routine, error) {
	data, err := os.ReadFile(lst)
	if err != nil {
		return nil, err
	}
	name, out := "?", map[string]*routine{}
	type prevT struct {
		addr, n int
		code    string
	}
	var prev *prevT
	for _, line := range strings.Split(strings.ToValidUTF8(string(data), "�"), "\n") {
		m := lineRe.FindStringSubmatch(line)
		if lab := labelRe.FindStringSubmatch(line); lab != nil {
			name = lab[1]
		}
		if m == nil {
			continue
		}
		addr64, _ := strconv.ParseUint(m[1], 16, 32)
		addr, code, src := int(addr64), notHexRe.ReplaceAllString(m[2], ""), m[3]
		if len(code)%2 != 0 || code == "" {
			prev = nil
			continue
		}
		b, _ := hex.DecodeString(code)
		r := out[name]
		if r == nil {
			r = &routine{at: addr}
			out[name] = r
		}
		if isJump(b) {
			start := addr
			if prev != nil && prev.addr+prev.n == addr && fuseRe.MatchString(prev.code) && (0x70 <= b[0] && b[0] <= 0x7F || b[0] == 0x0F) {
				start = prev.addr // (a compare or test that fuses with the jump)
			}
			s, _, _ := strings.Cut(src, ";")
			r.jumps = append(r.jumps, jump{start, addr + len(b) - 1, goesTo(b, addr+len(b)), strings.TrimSpace(s)})
		}
		prev = &prevT{addr, len(b), code}
	}
	return out, nil
}

func onBoundary(j jump) bool { return j.start/32 != j.end/32 || j.end%32 == 31 }

// JCC: what jcc.py LISTING HOT... prints, one line a jump (nothing: there are none)
func JCC(lst string, hot []string) ([]string, error) {
	all, err := routines(lst)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, arg := range hot {
		name, loops, _ := strings.Cut(arg, ":")
		r := all[name]
		if r == nil {
			return out, fmt.Errorf("jcc: the listing has no %s", name)
		}
		js := r.jumps
		if loops != "" {
			var spans [][2]int
			for _, j := range r.jumps {
				if j.to >= 0 && r.at <= j.to && j.to <= j.start {
					spans = append(spans, [2]int{j.to, j.end})
				}
			}
			js = nil
			for _, j := range r.jumps {
				for _, s := range spans {
					if s[0] <= j.start && j.start <= s[1] {
						js = append(js, j)
						break
					}
				}
			}
		}
		for _, j := range js {
			if onBoundary(j) {
				out = append(out, fmt.Sprintf("%s: %#x %s", name, j.start, j.src))
			}
		}
	}
	return out, nil
}
