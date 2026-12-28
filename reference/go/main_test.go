package nxcvector

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil { t.Fatal(err) }
	return b
}

func hkdfSHA512(ikm, salt, info []byte, length int) []byte {
	extract := hmac.New(sha512.New, salt)
	_, _ = extract.Write(ikm)
	prk := extract.Sum(nil)
	var out, previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		expand := hmac.New(sha512.New, prk)
		_, _ = expand.Write(previous)
		_, _ = expand.Write(info)
		_, _ = expand.Write([]byte{counter})
		previous = expand.Sum(nil)
		out = append(out, previous...)
	}
	return out[:length]
}

func openX(t *testing.T, key, nonce, ciphertext, aad []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.NewX(key)
	if err != nil { t.Fatal(err) }
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil { t.Fatal(err) }
	return plain
}

func TestArgon2idKnownAnswer(t *testing.T) {
	salt := mustHex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	got := argon2.IDKey([]byte("correct horse battery staple"), salt, 2, 65536, 1, 32)
	want := mustHex(t, "26995e5466d39be7d873e16782c02b073c718664e4dab83edaa7ef6d93fbc61b")
	if !bytes.Equal(got, want) { t.Fatalf("Argon2id mismatch: %x", got) }
}

func TestHKDFSHA512KnownAnswer(t *testing.T) {
	ikm := mustHex(t, "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	salt := mustHex(t, "101112131415161718191a1b1c1d1e1f")
	got := hkdfSHA512(ikm, salt, []byte("NXC-v1/data"), 32)
	want := mustHex(t, "75cd12befe7ca8a097296a9430943d663fa2760d443bf40644006feda1857dfd")
	if !bytes.Equal(got, want) { t.Fatalf("HKDF mismatch: %x", got) }
}

func TestXChaCha20Poly1305KnownAnswer(t *testing.T) {
	key := mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nonce := mustHex(t, "202122232425262728292a2b2c2d2e2f3031323334353637")
	aad := []byte("NXC-v1 deterministic test AAD")
	plain := []byte("NXC test vector: authenticated payload.")
	aead, err := chacha20poly1305.NewX(key)
	if err != nil { t.Fatal(err) }
	got := aead.Seal(nil, nonce, plain, aad)
	want := mustHex(t, "53010eeb0f5267ff18c835de3c2873eb1d34a448b7f668c188023d5d6a5dca7250384c2da08708078c257eeb47a18d2f0221f552fc9dd6")
	if !bytes.Equal(got, want) { t.Fatalf("XChaCha20-Poly1305 mismatch: %x", got) }
	if !bytes.Equal(openX(t, key, nonce, got, aad), plain) { t.Fatal("round trip mismatch") }
}

func TestHeaderAndDataFixtures(t *testing.T) {
	raw := mustHex(t, "4e58430d0a1a0a00010000008c0000000000000001000100000001000200000001000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7")
	wrapped := mustHex(t, "24880471eab2a52ddabc8bff06721ca7d82778a6de6f1e9bcec3e50977b7f9358a3964b11b350e179fddd51307674388")
	salt := raw[36:52]
	kek := argon2.IDKey([]byte("correct horse battery staple"), salt, 2, 65536, 1, 32)
	master := openX(t, kek, raw[68:92], wrapped, raw[:68])
	if !bytes.Equal(master, mustHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")) { t.Fatal("master key mismatch") }

	record := mustHex(t, "0100000000000000000000000102030405060708090a0b0c0d0e0f10000000000000000012000000000000001200000000000000d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef")
	encrypted := mustHex(t, "c34bada5b76c7a4cbc9710ffc733aff7765a4910ce365fcd391b274d48cfb3e1d44d")
	aid := raw[52:68]
	dataKey := hkdfSHA512(master, aid, []byte("NXC-v1/data"), 32)
	plain := openX(t, dataKey, record[52:76], encrypted, append(append([]byte{}, raw[:68]...), record...))
	if string(plain) != "NXC vector payload" { t.Fatalf("DATA plaintext mismatch: %q", plain) }
}

func TestCompleteArchiveFixture(t *testing.T) {
	raw, err := os.ReadFile("../../tests/fixtures/nxc-v1-complete.bin")
	if err != nil { t.Fatal(err) }
	if len(raw) < 140+76+16 { t.Fatal("fixture too short") }
	header := raw[:140]
	if !bytes.Equal(header[:8], []byte{0x4e, 0x58, 0x43, 0x0d, 0x0a, 0x1a, 0x0a, 0x00}) { t.Fatal("bad magic") }
	if binary.LittleEndian.Uint32(header[12:16]) != 140 { t.Fatal("bad header length") }
	salt, aid, wrapNonce := header[36:52], header[52:68], header[68:92]
	kek := argon2.IDKey([]byte("correct horse battery staple"), salt, 2, 65536, 1, 32)
	master := openX(t, kek, wrapNonce, header[92:140], header[:68])
	dataKey := hkdfSHA512(master, aid, []byte("NXC-v1/data"), 32)
	manifestKey := hkdfSHA512(master, aid, []byte("NXC-v1/manifest"), 32)
	footerKey := hkdfSHA512(master, aid, []byte("NXC-v1/footer"), 32)

	readRecord := func(offset int, key []byte, expectedType byte, expectedSeq uint64) (int, []byte) {
		t.Helper()
		if offset+76 > len(raw) { t.Fatal("truncated record header") }
		rh := raw[offset:offset+76]
		if rh[0] != expectedType { t.Fatalf("record type %d, expected %d", rh[0], expectedType) }
		if binary.LittleEndian.Uint64(rh[4:12]) != expectedSeq { t.Fatal("record sequence mismatch") }
		payloadLen := binary.LittleEndian.Uint64(rh[44:52])
		end := offset + 76 + int(payloadLen) + 16
		if end > len(raw) { t.Fatal("truncated record payload") }
		aad := append(append([]byte{}, header[:68]...), rh...)
		plain := openX(t, key, rh[52:76], raw[offset+76:end], aad)
		return end, plain
	}
	offset, data := readRecord(140, dataKey, 1, 0)
	if string(data) != "NXC vector payload" { t.Fatalf("DATA mismatch: %q", data) }
	offset, manifest := readRecord(offset, manifestKey, 2, 1)
	if offset != 600 { t.Fatalf("MANIFEST end offset %d, expected 600", offset) }
	wantManifest := []byte("{\"archive_id\":\"b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\",\"files\":[{\"chunks\":[{\"index\":0,\"offset\":\"140\",\"plain_length\":\"18\",\"sequence\":\"0\"}],\"id\":\"0102030405060708090a0b0c0d0e0f10\",\"kind\":\"file\",\"mode\":420,\"mtime_ns\":null,\"path\":\"vector.txt\",\"size\":\"18\"}],\"schema\":1}")
	if !bytes.Equal(manifest, wantManifest) { t.Fatalf("MANIFEST mismatch: %s", manifest) }
	offset, footer := readRecord(offset, footerKey, 3, 2)
	wantFooter := []byte("{\"data_record_count\":\"1\",\"manifest_offset\":\"250\",\"manifest_sequence\":\"1\",\"schema\":1,\"total_record_count\":\"3\"}")
	if !bytes.Equal(footer, wantFooter) { t.Fatalf("FOOTER mismatch: %s", footer) }
	if offset != len(raw) { t.Fatalf("trailing bytes: parsed %d of %d", offset, len(raw)) }
}
