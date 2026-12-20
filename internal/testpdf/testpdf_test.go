// Copyright 2026 The Guard Spec Authors
// SPDX-License-Identifier: Apache-2.0

package testpdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func inflate(t *testing.T, data []byte) []byte {
	t.Helper()
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("zlib reader: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	return out
}

// checkXref parses the classic cross-reference table and checks that every
// in-use entry points at the matching "N 0 obj" header and that startxref
// points at the table.
func checkXref(t *testing.T, pdf []byte) int {
	t.Helper()
	s := string(pdf)
	if !strings.HasPrefix(s, "%PDF-1.7\n") {
		t.Fatalf("missing header: %q", s[:min(len(s), 20)])
	}
	if !strings.HasSuffix(s, "%%EOF\n") {
		t.Fatalf("missing %%%%EOF trailer")
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no startxref")
	}
	xref, _ := strconv.Atoi(m[1])
	if !strings.HasPrefix(s[xref:], "xref\n0 ") {
		t.Fatalf("startxref %d does not point at xref: %q", xref, s[xref:xref+10])
	}
	lines := strings.Split(s[xref:], "\n")
	var count int
	if _, err := fmt.Sscanf(lines[1], "0 %d", &count); err != nil {
		t.Fatalf("xref subsection header %q: %v", lines[1], err)
	}
	if lines[2] != "0000000000 65535 f " {
		t.Fatalf("free entry = %q", lines[2])
	}
	for num := 1; num < count; num++ {
		e := lines[2+num]
		off, err := strconv.Atoi(e[:10])
		if err != nil || !strings.HasSuffix(e, " 00000 n ") {
			t.Fatalf("bad xref entry %d: %q", num, e)
		}
		want := fmt.Sprintf("%d 0 obj\n", num)
		if !strings.HasPrefix(s[off:], want) {
			t.Fatalf("entry %d offset %d points at %q, want %q", num, off, s[off:off+12], want)
		}
	}
	if !strings.Contains(s, fmt.Sprintf("trailer\n<< /Size %d /Root ", count)) {
		t.Fatalf("trailer /Size mismatch, want %d", count)
	}
	return count - 1
}

func TestBuilderObjectsAndXref(t *testing.T) {
	b := &Builder{}
	r := b.Reserve()
	n := b.Add("<< /Type /Catalog >>")
	s := b.AddStream("<< /Filter /FlateDecode", []byte("abc"))
	r2 := b.Reserve()
	if r != 1 || n != 2 || s != 3 || r2 != 4 {
		t.Fatalf("object numbers = %d %d %d %d, want 1 2 3 4", r, n, s, r2)
	}
	b.Set(r, "(reserved)")
	b.SetStream(r2, "<<", []byte("hello"))

	pdf := b.Bytes(n, "/Info 1 0 R")
	if got := checkXref(t, pdf); got != 4 {
		t.Fatalf("objects = %d, want 4", got)
	}
	str := string(pdf)
	for _, want := range []string{
		"1 0 obj\n(reserved)\nendobj\n",
		"3 0 obj\n<< /Filter /FlateDecode /Length 3 >>\nstream\nabc\nendstream\nendobj\n",
		"4 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n",
		"/Root 2 0 R /Info 1 0 R >>",
	} {
		if !strings.Contains(str, want) {
			t.Errorf("output lacks %q", want)
		}
	}

	// Without an extra trailer there is exactly one space before >>.
	plain := (&Builder{}).Bytes(0, "")
	if !strings.Contains(string(plain), "<< /Size 1 /Root 0 0 R >>") {
		t.Errorf("empty trailer = %q", plain)
	}
	checkXref(t, plain)
}

func TestFlate(t *testing.T) {
	in := []byte("BT /F1 12 Tf (hi) Tj ET")
	if got := inflate(t, Flate(in)); !bytes.Equal(got, in) {
		t.Fatalf("round trip = %q", got)
	}
	n := 3<<20 + 5
	z := FlateRepeat('A', n)
	if len(z) >= n/100 {
		t.Errorf("compressed %d bytes into %d, expected a bomb-like ratio", n, len(z))
	}
	got := inflate(t, z)
	if len(got) != n || bytes.Count(got, []byte{'A'}) != n {
		t.Fatalf("FlateRepeat inflated to %d bytes", len(got))
	}
	if got := inflate(t, FlateRepeat('x', 0)); len(got) != 0 {
		t.Fatalf("FlateRepeat(0) = %d bytes", len(got))
	}
}

func TestLiteral(t *testing.T) {
	cases := map[string]string{
		"":          "()",
		"plain":     "(plain)",
		"a(b)c\\":   `(a\(b\)c\\)`,
		"l1\r\nl2":  `(l1\r\nl2)`,
		"\x01\xe9~": `(\001\351~)`,
	}
	for in, want := range cases {
		if got := Literal(in); got != want {
			t.Errorf("Literal(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextString(t *testing.T) {
	if got := TextString("Aé"); got != "<FEFF004100E9>" {
		t.Errorf("TextString = %q", got)
	}
	// A rune outside the BMP becomes a surrogate pair.
	if got := TextString("😀"); got != "<FEFFD83DDE00>" {
		t.Errorf("TextString(emoji) = %q", got)
	}
}

func TestUnicodeFont(t *testing.T) {
	f := &UnicodeFont{Runes: []rune{'x', 'ệ', '😀'}}
	if got := f.Encode("ệx😀"); got != "<000200010003>" {
		t.Errorf("Encode = %q", got)
	}
	cm := f.cmap()
	for _, want := range []string{"3 beginbfchar\n", "<0001> <0078>\n", "<0002> <1EC7>\n", "<0003> <D83DDE00>\n", "endcmap"} {
		if !strings.Contains(cm, want) {
			t.Errorf("cmap lacks %q", want)
		}
	}
	defer func() {
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "not in the font") {
			t.Errorf("Encode of an unknown rune: recover = %v", r)
		}
	}()
	f.Encode("q")
}

func TestShowTextAndParagraphs(t *testing.T) {
	if got := ShowText("a(b", 12, 72, 720); got != "BT /F1 12 Tf 72 720 Td (a\\(b) Tj ET\n" {
		t.Errorf("ShowText = %q", got)
	}
	got := Paragraphs([]string{"one", "two"}, 10)
	want := "BT /F1 10 Tf 11.5 TL 36 770 Td\n(one) Tj T*\n(two) Tj T*\nET\n"
	if got != want {
		t.Errorf("Paragraphs = %q, want %q", got, want)
	}
}

func TestSimple(t *testing.T) {
	pdf := Simple("hello")
	checkXref(t, pdf)
	s := string(pdf)
	for _, want := range []string{
		"/Type /Catalog /Pages 2 0 R >>",
		"/Type /Pages /Kids [4 0 R] /Count 1",
		"/MediaBox [0 0 612 792]",
		"(hello) Tj",
		"/BaseFont /Helvetica",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Simple output lacks %q", want)
		}
	}
	if strings.Contains(s, "/AcroForm") || strings.Contains(s, "/Annots") {
		t.Errorf("Simple has forms or annotations")
	}
}

func TestBuildFullDocument(t *testing.T) {
	font := &UnicodeFont{Runes: []rune("chào")}
	var hookNum int
	pdf := Build(Document{
		Unicode: font,
		Pages: []Page{
			{
				Content:  "BT /F2 12 Tf " + font.Encode("chào") + " Tj ET",
				Compress: true,
				Annots:   []string{"<< /Type /Annot /Subtype /Text /P %PAGE% /Contents " + TextString("note") + " >>"},
				XObjects: "/Im1 5 0 R",
				Width:    300,
				Height:   400,
			},
			{RawStream: []byte("raw"), RawDict: "/Filter /Custom"},
			{Content: "plain"},
		},
		Fields:    []string{"<< /FT /Tx /T (name) /V (val) /P %PAGE% >>"},
		Catalog:   "/Lang (vi)",
		Trailer:   "/ID [<00> <00>]",
		Objects:   []string{"<< /Extra true >>"},
		ObjectsFn: func(b *Builder) { hookNum = b.Add("<< /Hook true >>") },
	})
	n := checkXref(t, pdf)
	s := string(pdf)
	if hookNum == 0 || !strings.Contains(s, fmt.Sprintf("%d 0 obj\n<< /Hook true >>", hookNum)) {
		t.Errorf("ObjectsFn object %d not written", hookNum)
	}
	if !strings.Contains(s, fmt.Sprintf("%d 0 obj\n<< /Extra true >>", hookNum+1)) {
		t.Errorf("Objects entry not written after the hook")
	}
	// Pages are reserved right after the extra objects.
	p1, p2, p3 := hookNum+2, hookNum+3, hookNum+4
	field := hookNum + 5
	for _, want := range []string{
		fmt.Sprintf("/Kids [%d 0 R %d 0 R %d 0 R] /Count 3", p1, p2, p3),
		fmt.Sprintf("%d 0 obj\n<< /FT /Tx /T (name) /V (val) /P %d 0 R >>", field, p1),
		fmt.Sprintf("/AcroForm << /Fields [%d 0 R]", field),
		"/Lang (vi) >>",
		"/ID [<00> <00>] >>",
		"/MediaBox [0 0 300 400]",
		"/XObject << /Im1 5 0 R >>",
		"/F2 ",
		"/Subtype /Type0",
		"/ToUnicode ",
		"<< /Filter /Custom /Length 3 >>\nstream\nraw\n",
		"<< /Length 5 >>\nstream\nplain\n",
		fmt.Sprintf("/P %d 0 R /Contents <FEFF006E006F00740065>", p1),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Build output lacks %q", want)
		}
	}
	if c := strings.Count(s, "/Annots ["); c != 1 {
		t.Errorf("pages with /Annots = %d, want 1 (first page only)", c)
	}
	// The compressed content stream inflates back to the page content.
	idx := strings.Index(s, "<< /Filter /FlateDecode /Length ")
	if idx < 0 {
		t.Fatal("no compressed content stream")
	}
	var length int
	if _, err := fmt.Sscanf(s[idx+len("<< /Filter /FlateDecode /Length "):], "%d", &length); err != nil {
		t.Fatalf("stream length: %v", err)
	}
	start := strings.Index(s[idx:], "stream\n") + idx + len("stream\n")
	if got := string(inflate(t, pdf[start:start+length])); !strings.Contains(got, font.Encode("chào")) {
		t.Errorf("inflated content = %q", got)
	}
	if n < 12 {
		t.Errorf("only %d objects", n)
	}
}

func TestBuildNoPages(t *testing.T) {
	pdf := Build(Document{Fields: []string{"<< /P %PAGE% >>"}})
	checkXref(t, pdf)
	s := string(pdf)
	if !strings.Contains(s, "/Kids [] /Count 0") || !strings.Contains(s, "<< /P 0 0 R >>") {
		t.Errorf("empty document = %q", s)
	}
}

func TestEncrypted(t *testing.T) {
	for _, name := range []string{"encrypted-user-password.pdf", "encrypted-owner-only.pdf", "encrypted-attack.pdf", "encrypted-small.pdf"} {
		b := Encrypted(name)
		if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.Contains(b, []byte("/Encrypt")) {
			t.Errorf("%s is not an encrypted PDF", name)
		}
	}
	defer func() {
		if r := recover(); r == nil || !strings.HasPrefix(fmt.Sprint(r), "testpdf: ") {
			t.Errorf("missing fixture: recover = %v", r)
		}
	}()
	Encrypted("missing.pdf")
}
