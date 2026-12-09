package jcs

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"testing"
)

func TestRFC8785Example(t *testing.T) {
	in := `{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestRFC8785PropertySorting(t *testing.T) {
	in := `{
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "\ud83d\ude00": "Emoji: Grinning Face",
  "\u0080": "Control",
  "\u00f6": "Latin Small Letter O With Diaeresis"
}`
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestRFC8785Numbers(t *testing.T) {
	cases := map[string]string{
		"0000000000000000": "0",
		"8000000000000000": "0",
		"0000000000000001": "5e-324",
		"8000000000000001": "-5e-324",
		"7fefffffffffffff": "1.7976931348623157e+308",
		"ffefffffffffffff": "-1.7976931348623157e+308",
		"4340000000000000": "9007199254740992",
		"c340000000000000": "-9007199254740992",
		"4430000000000000": "295147905179352830000",
		"44b52d02c7e14af5": "9.999999999999997e+22",
		"44b52d02c7e14af6": "1e+23",
		"44b52d02c7e14af7": "1.0000000000000001e+23",
		"444b1ae4d6e2ef4e": "999999999999999700000",
		"444b1ae4d6e2ef4f": "999999999999999900000",
		"444b1ae4d6e2ef50": "1e+21",
		"3eb0c6f7a0b5ed8c": "9.999999999999997e-7",
		"3eb0c6f7a0b5ed8d": "0.000001",
		"41b3de4355555553": "333333333.3333332",
		"41b3de4355555554": "333333333.33333325",
		"41b3de4355555555": "333333333.3333333",
		"41b3de4355555556": "333333333.3333334",
		"41b3de4355555557": "333333333.33333343",
		"becbf647612f3696": "-0.0000033333333333333333",
		"43143ff3c1cb0959": "1424953923781206.2",
	}
	for bits, want := range cases {
		raw, err := hex.DecodeString(bits)
		if err != nil {
			t.Fatal(err)
		}
		f := math.Float64frombits(binary.BigEndian.Uint64(raw))
		got, err := formatNumber(f)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s: got %s, want %s", bits, got, want)
		}
	}
	for _, bits := range []uint64{0x7fffffffffffffff, 0x7ff0000000000000} {
		if _, err := formatNumber(math.Float64frombits(bits)); err == nil {
			t.Fatalf("%x formatted without error", bits)
		}
	}
}

func TestStringsStayJSONStrings(t *testing.T) {
	got, err := Canonicalize([]byte(`"npm test"`))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `"npm test"` {
		t.Fatalf("got %s", got)
	}
	got, err = Canonicalize([]byte("\"line\\u2028sep\\u007f\\u001f\""))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "\"line\u2028sep\u007f\\u001f\"" {
		t.Fatalf("got %q", got)
	}
}

func TestRejectsNonIJSON(t *testing.T) {
	for _, in := range []string{
		`{"a":1,"a":2}`,
		`"\ud800"`,
		"\"\xff\"",
		`{"a":1} {}`,
		`[1,]`,
	} {
		if _, err := Canonicalize([]byte(in)); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestWhitespaceAndOrderDoNotMatter(t *testing.T) {
	a, err := Canonicalize([]byte(`{"b": [1, 2.0, {"y":true,"x":null}], "a": "s"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Canonicalize([]byte(`{"a":"s","b":[1,2,{"x":null,"y":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) || string(a) != `{"a":"s","b":[1,2,{"x":null,"y":true}]}` {
		t.Fatalf("%s vs %s", a, b)
	}
}
