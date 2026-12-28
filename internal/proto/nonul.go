package proto

import "strings"

// NoNUL is s as PostgreSQL can hold it. A NUL character or a broken UTF-8
// sequence from a machine or a user would refuse the whole write it is in,
// other customers' records with it.
func NoNUL(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// NoNULJSON is NoNUL for a JSON document, and for what only claims to be one.
func NoNULJSON(doc string) string {
	doc = strings.ToValidUTF8(doc, "\uFFFD")
	if !strings.Contains(doc, `\u0000`) {
		return doc
	}
	var b strings.Builder
	for i := 0; i < len(doc); i++ {
		if doc[i] != '\\' || i+1 == len(doc) {
			b.WriteByte(doc[i])
			continue
		}
		if strings.HasPrefix(doc[i:], `\u0000`) {
			i += 5
			continue
		}
		b.WriteString(doc[i : i+2])
		i++
	}
	return b.String()
}
