package k15

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// jsonObj: a JSON object whose keys keep their order, written as Python's json.dump(obj,
// f, indent=1) writes it (ensure_ascii: all but printable ASCII escaped; no newline at the end)
type jsonObj []jsonKV

type jsonKV struct {
	k string
	v any
}

func (o jsonObj) encode() string {
	var b strings.Builder
	o.write(&b, 0)
	return b.String()
}

func (o jsonObj) write(b *strings.Builder, level int) {
	if len(o) == 0 {
		b.WriteString("{}")
		return
	}
	b.WriteString("{")
	indent := "\n" + strings.Repeat(" ", level+1)
	for i, kv := range o {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(indent)
		jsonString(b, kv.k)
		b.WriteString(": ")
		switch v := kv.v.(type) {
		case jsonObj:
			v.write(b, level+1)
		case string:
			jsonString(b, v)
		case int:
			b.WriteString(strconv.Itoa(v))
		default:
			panic(fmt.Sprintf("jsonObj: %T", v))
		}
	}
	b.WriteString("\n" + strings.Repeat(" ", level) + "}")
}

func jsonString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case ' ' <= r && r <= '~':
				b.WriteRune(r)
			case r > 0xFFFF:
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, r1, r2)
			default:
				fmt.Fprintf(b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
}
