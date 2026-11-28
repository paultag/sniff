package parser

import (
	"testing"
)

func TestLengthFromData(t *testing.T) {
	cases := []struct{
		data     []byte
		index    int
		expected int
	}{
		{[]byte{0x00, 0x00}, 0, 0},
		{[]byte{0x00, 0xf0}, 0, 240},
		{[]byte{0x01, 0x01}, 0, 257},
		{[]byte{0x01, 0x00}, 0, 256},
		{[]byte{0x01, 0x00, 0x00}, 1, 0},
		{[]byte{0x01, 0x00, 0xff}, 0, 256},
	}

	for ix, data := range cases {
		seen := lengthFromData(data.data, data.index)
		if seen != data.expected {
			t.Errorf("Test case #%d, saw %d, expected %d", ix, seen, data.expected)
		}
	}
}

func TestGetSNIBlock(t *testing.T) {
	cases := []struct{
		data     []byte
		hostname string
		err      bool
	}{
		{
			[]byte{0x00, 0x06, 0x00, 0x00, 0x03, 0x66, 0x6f, 0x6f},
			"foo",
			false,
		},
		{
			[]byte{0x00, 0x06, 0x01, 0x00, 0x03, 0x66, 0x6f, 0x6f},
			"",
			true,
		},
		{
			[]byte{
				0x01, 0x06, 0x01, 0x00, 0x03, 0x66, 0x6f, 0x6f,
				0x00, 0x06, 0x00, 0x00, 0x03, 0x66, 0x6f, 0x6f,
			},
			"",
			true,
		},
		{
			[]byte{
				0x00, 0x06, 0x01, 0x00, 0x03, 0x66, 0x6f, 0x6f,
				0x00, 0x06, 0x00, 0x00, 0x03, 0x66, 0x6f, 0x6f,
			},
			"foo",
			false,
		},
	}

	for ix, data := range cases {
		sni, err := GetSNIBlock(data.data)

		sawErr := (err != nil)
		if sawErr != data.err {
			t.Errorf("Unexpected error status in test case #%d, error present %v, expected %v", ix, sawErr, data.err)
		} else {
			seen := string(sni)
			expected := data.hostname

			if seen != expected {
				t.Errorf("IN test case #%d, saw hostname %s, expected %s", ix, seen, expected)
			}
		}
	}
}

func cmpByteSlice(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for ix, val := range a {
		if val != b[ix] {
			return false
		}
	}

	return true
}

func TestGetSNBlock(t *testing.T) {
	cases := []struct{
		data     []byte
		err      bool
		expected []byte
	}{
		{
			[]byte{0x00, 0x07, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03},
			false,
			[]byte{0x01, 0x02, 0x03},
		},
		{
			[]byte{0x01, 0x07, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03},
			true,
			[]byte{},
		},
	}

	for ix, data := range cases {
		sn, err := GetSNBlock(data.data)

		sawErr := (err != nil)
		if sawErr != data.err {
			t.Errorf("Unexpected error status in test case #%d, error present %v, expected %v", ix, sawErr, data.err)
		} else {
			if !cmpByteSlice(sn, data.expected) {
				t.Errorf("IN test case #%d, saw SN %#v, expected %#v", ix, sn, data.expected)
			}
		}
	}
	
}

// A Server Name extension whose declared length runs past the data must return an error, not panic.
// GetSNBlock previously sliced data[index+4:endIndex] with an endIndex taken from the ClientHello, so a
// crafted length (here 0xffff) panicked with "slice bounds out of range".
func TestGetSNBlockLengthOverrun(t *testing.T) {
	// extension length 7, then type 0x0000, name length 0xffff, 3 bytes of data
	data := []byte{0x00, 0x07, 0x00, 0x00, 0xff, 0xff, 0x01, 0x02, 0x03}
	if _, err := GetSNBlock(data); err == nil {
		t.Fatal("expected an error for a Server Name length past the data, got nil")
	}
}

// A full ClientHello whose SNI extension declares length 0xffff must be rejected without panicking.
func TestGetHostnameMalformedDoesNotPanic(t *testing.T) {
	h := []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0x03, 0x03}
	h = append(h, make([]byte, 32)...)                                        // random
	h = append(h, 0x00)                                                       // session id length 0
	h = append(h, 0x00, 0x02, 0x13, 0x01)                                     // cipher suites
	h = append(h, 0x01, 0x00)                                                 // compression methods
	h = append(h, 0x00, 0x08, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00) // extensions: SNI, declared length 0xffff
	if _, err := GetHostname(h); err == nil {
		t.Fatal("expected an error for a malformed ClientHello, got nil")
	}
}
