package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// Vectors produced by the Termux-validated Python reference
// (fairplay.py / verify_plaintext.py from the appleseum + FairPlay lab,
// which decrypted a real App Store IPA with 256 binaries / 153,552 pages and
// 0 pre-encryption hash mismatches). They pin the Go port to that algorithm.

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad vector hex: %v", err)
	}
	return raw
}

func TestFairPlayMixerVector(t *testing.T) {
	in := mustHexBytes(t, "000102030405060708090a0b0c0d0e0f")
	var state [8]uint16
	for i := 0; i < 8; i++ {
		state[i] = binary.BigEndian.Uint16(in[i*2 : i*2+2])
	}
	out := fpMixFinish(state)
	got := make([]byte, 16)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint16(got[i*2:i*2+2], out[i])
	}
	want := "701bc334164a1a54e80d03150d2c9d22"
	if hex.EncodeToString(got) != want {
		t.Fatalf("mixer vector mismatch: got %s want %s", hex.EncodeToString(got), want)
	}
}

func TestFairPlayWorkKeyVector(t *testing.T) {
	cred := mustHexBytes(t, "000102030405060708090a0b0c0d0e0f")
	sinf := mustHexBytes(t,
		"0000020173696e66000001f973636869000000116e616d6553796e7468417070000000001869766976"+
			"6465666768696a6b6c6d6e6f70717273000001c8707269762db314dae49582749240b8932ff22595a15a"+
			"b8afb30102e45a5c42b9723d5f720c05dad429fe82774ea88532be2bdfe6e224eb02fae376d9d7f8ac90"+
			"4036085ab645665d536a0d66d5b05f537c8f48f91a5787c73b4c32d1bca45d45a30014e10cb93118125b"+
			"348c9217751a1a2ca8337164a831ce494eab916e9fcd3c0a4802b657f233cc928082c2f6cbb35e14a4df"+
			"de1c7e0b46060e2d8fbc334f44f80486dc29ea855201f790b9c5b63eafc21d64dc1bb8075fe293fb9bb8"+
			"4c6db517f656e892db0d84a545b664cdcdb2ceee0a89b1d38a0a4b3978650297b29b2b946f4094e52164"+
			"e31eb19c1aded5b5bbd57e9518b6656680b29cf957feee955f22e3b9aa989d8f63206541b0f3f36c0c88"+
			"9a086a33935d249d7905645d6284d3702a580f1b3e5409b34df6441c825b6f4492f918112184f840e5e2"+
			"a8b31a49a1d11a068400f8105817a0784680f90e0b25afd884dd47b0a6f00e397a381e2247b7b2a421a0"+
			"c1ec31b695d75040158b9d9203771e277fdec86de2382ce3995e17223e21be6a7e25bbfaf340492e0d23"+
			"a366fa4fc30e4fc94a89f97704d81095055ebeb33dfe399ba6d07d76ea7761c8370ddcc39836e02cf570"+
			"10c1293fe585994b1178")
	work, err := fpDeriveWorkKey(cred, sinf)
	if err != nil {
		t.Fatalf("fpDeriveWorkKey: %v", err)
	}
	if hex.EncodeToString(work[:]) != "101112131415161718191a1b1c1d1e1f" {
		t.Fatalf("work key mismatch: %x", work)
	}
}

func TestFairPlayPageKeyAndDecryptVector(t *testing.T) {
	work := mustHexBytes(t, "101112131415161718191a1b1c1d1e1f")
	wrapped := mustHexBytes(t, "c8c9cacbcccdcecfd0d1d2d3d4d5d6d7")
	iv := mustHexBytes(t, "dcdddedfe0e1e2e3e4e5e6e7e8e9eaeb")
	var workArr, wrappedArr, ivArr [16]byte
	copy(workArr[:], work)
	copy(wrappedArr[:], wrapped)
	copy(ivArr[:], iv)

	pageKey, err := fpDerivePageKey(workArr, wrappedArr, 12345)
	if err != nil {
		t.Fatalf("fpDerivePageKey: %v", err)
	}
	if hex.EncodeToString(pageKey[:]) != "496fb74242d2281a9959c3e21f5d714a" {
		t.Fatalf("page key mismatch: %x", pageKey)
	}

	plain := make([]byte, fpPageSize)
	for i := range plain {
		plain[i] = byte((i*7 + 3) & 0xFF)
	}
	cipherPage, err := fpAesCBC(pageKey[:], ivArr[:], plain, true)
	if err != nil {
		t.Fatalf("encrypt page: %v", err)
	}
	ctSum := sha256.Sum256(cipherPage)
	if hex.EncodeToString(ctSum[:]) != "760fe2226bb112334fb9bf0fe0efe1753ffc2f41e5c141532320227b62676fba" {
		t.Fatalf("ciphertext vector mismatch: %x", ctSum)
	}
	decrypted, err := fpAesCBC(pageKey[:], ivArr[:], cipherPage, false)
	if err != nil {
		t.Fatalf("decrypt page: %v", err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatal("AES-CBC round trip mismatch")
	}

	// Full fpDecryptMacho path on the reference fixture layout (cryptoff
	// 0x4000 -> absolute page index 4, as in the Python fixture builder).
	const cryptoff = 0x4000
	machoPageKey, err := fpDerivePageKey(workArr, wrappedArr, cryptoff/fpPageSize)
	if err != nil {
		t.Fatalf("fpDerivePageKey(page 4): %v", err)
	}
	cipherPage, err = fpAesCBC(machoPageKey[:], ivArr[:], plain, true)
	if err != nil {
		t.Fatalf("encrypt fixture page: %v", err)
	}
	macho := make([]byte, cryptoff+fpPageSize)
	binary.LittleEndian.PutUint32(macho[0:4], 0xFEEDFACF)
	binary.LittleEndian.PutUint32(macho[4:8], fpArm64CPU)
	binary.LittleEndian.PutUint32(macho[8:12], 0)
	binary.LittleEndian.PutUint32(macho[12:16], 2)
	binary.LittleEndian.PutUint32(macho[16:20], 1)
	binary.LittleEndian.PutUint32(macho[20:24], 24)
	binary.LittleEndian.PutUint32(macho[32:36], lcEncInfo64)
	binary.LittleEndian.PutUint32(macho[36:40], 24)
	binary.LittleEndian.PutUint32(macho[40:44], cryptoff)
	binary.LittleEndian.PutUint32(macho[44:48], fpPageSize)
	binary.LittleEndian.PutUint32(macho[48:52], 1)
	copy(macho[cryptoff:], cipherPage)

	supf := []byte{3, '5', '0', '7', 0, 0, 0, 0, 0, 0, 0, 1}
	archLen := 32 + 32
	arch := make([]byte, 12)
	binary.BigEndian.PutUint32(arch[0:4], uint32(archLen))
	binary.BigEndian.PutUint32(arch[4:8], fpArm64CPU)
	supf = append(supf, arch...)
	supf = append(supf, make([]byte, 20)...)
	pages := make([]byte, 4)
	binary.BigEndian.PutUint32(pages, 1)
	supf = append(supf, pages...)
	supf = append(supf, wrapped...)
	supf = append(supf, iv...)

	clear, pageCount, err := fpDecryptMacho(macho, workArr, supf)
	if err != nil {
		t.Fatalf("fpDecryptMacho: %v", err)
	}
	if pageCount != 1 {
		t.Fatalf("page count = %d, want 1", pageCount)
	}
	if binary.LittleEndian.Uint32(clear[48:52]) != 0 {
		t.Fatal("cryptid was not cleared")
	}
	if !bytes.Equal(clear[cryptoff:cryptoff+fpPageSize], plain) {
		t.Fatal("decrypted page does not match the reference plaintext")
	}
}

func TestVerifyPlaintextSynthetic(t *testing.T) {
	// Synthetic signed Mach-O slice: 1 code page (codeLimit 4096), SHA-256
	// CodeDirectory (version 0x20500) with a preEncryptOffset table, matching
	// verify_plaintext.py's layout.
	const (
		codeLimit = 0x1000
		sigOff    = 0x2000
		cdOff     = 20 // SuperBlob header (12) + one index entry (8)
		preOffset = 96 // CodeDirectory header size for version 0x20500
	)
	page := make([]byte, codeLimit)
	for i := range page {
		page[i] = byte(i*13 + 5)
	}

	image := make([]byte, sigOff)
	copy(image[0:codeLimit], page)
	binary.LittleEndian.PutUint32(image[0:4], 0xFEEDFACF)
	binary.LittleEndian.PutUint32(image[4:8], fpArm64CPU)
	binary.LittleEndian.PutUint32(image[16:20], 1)
	binary.LittleEndian.PutUint32(image[20:24], 16)
	binary.LittleEndian.PutUint32(image[32:36], lcCodeSig)
	binary.LittleEndian.PutUint32(image[36:40], 16)
	binary.LittleEndian.PutUint32(image[40:44], sigOff)
	binary.LittleEndian.PutUint32(image[44:48], uint32(20+preOffset+32))

	sum := sha256.Sum256(image[0:codeLimit])

	cd := make([]byte, preOffset+32)
	binary.BigEndian.PutUint32(cd[0:4], csMagicCD)
	binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
	binary.BigEndian.PutUint32(cd[8:12], 0x20500)
	binary.BigEndian.PutUint32(cd[16:20], uint32(preOffset))
	binary.BigEndian.PutUint32(cd[20:24], preOffset+64) // ident offset (unused by verifier)
	binary.BigEndian.PutUint32(cd[28:32], 1)            // nCodeSlots
	binary.BigEndian.PutUint32(cd[32:36], codeLimit)
	cd[36] = 32 // hashSize
	cd[37] = 2  // hashType sha256
	cd[38] = 0  // platform
	cd[39] = 12 // pageShift (4096)
	binary.BigEndian.PutUint32(cd[92:96], preOffset)
	copy(cd[preOffset:], sum[:])

	super := make([]byte, 20+len(cd))
	binary.BigEndian.PutUint32(super[0:4], csMagicEmbed)
	binary.BigEndian.PutUint32(super[8:12], 1)
	binary.BigEndian.PutUint32(super[12:16], 0)
	binary.BigEndian.PutUint32(super[16:20], cdOff)
	copy(super[20:], cd)
	if len(super) != 20+preOffset+32 {
		t.Fatalf("superblob length %d", len(super))
	}
	image = append(image, super...)

	checked, bad := fpVerifySlice(image, 0, len(image))
	if checked != 1 || bad != 0 {
		t.Fatalf("valid page: checked=%d bad=%d, want 1/0", checked, bad)
	}
	image[100] ^= 0xFF
	checked, bad = fpVerifySlice(image, 0, len(image))
	if checked != 1 || bad != 1 {
		t.Fatalf("tampered page: checked=%d bad=%d, want 1/1", checked, bad)
	}
}

func TestFairPlayWorkKey440PrivVector(t *testing.T) {
	// a-Shell mini App Store IPA: SINF priv is 440 bytes (432-byte AES-CBC record + 8 zero bytes).
	// Vector from the Termux reference fairplay.py.
	cred := mustHexBytes(t, "000102030405060708090a0b0c0d0e0f")
	sinf := mustHexBytes(t,
		"000001f973696e66000001f173636869000000116e616d6553796e74684170700000000018697669766465666768696a" +
		"6b6c6d6e6f70717273000001c0707269762db314dae49582749240b8932ff22595a15ab8afb30102e45a5c42b9723d5f" +
		"720c05dad429fe82774ea88532be2bdfe6e224eb02fae376d9d7f8ac904036085ab645665d536a0d66d5b05f537c8f48" +
		"f91a5787c73b4c32d1bca45d45a30014e10cb93118125b348c9217751a1a2ca8337164a831ce494eab916e9fcd3c0a48" +
		"02b657f233cc928082c2f6cbb35e14a4dfde1c7e0b46060e2d8fbc334f44f80486dc29ea855201f790b9c5b63eafc21d" +
		"64dc1bb8075fe293fb9bb84c6db517f656e892db0d84a545b664cdcdb2ceee0a89b1d38a0a4b3978650297b29b2b946f" +
		"4094e52164e31eb19c1aded5b5bbd57e9518b6656680b29cf957feee955f22e3b9aa989d8f63206541b0f3f36c0c889a" +
		"086a33935d249d7905645d6284d3702a580f1b3e5409b34df6441c825b6f4492f918112184f840e5e2a8b31a49a1d11a" +
		"068400f8105817a0784680f90e0b25afd884dd47b0a6f00e397a381e2247b7b2a421a0c1ec31b695d75040158b9d9203" +
		"771e277fdec86de2382ce3995e17223e21be6a7e25bbfaf340492e0d23a366fa4fc30e4fc94a89f97704d81095055ebe" +
		"b33dfe399ba6d07d76ea7761c8370ddcc30000000000000000")
	if len(sinf) == 0 {
		t.Fatal("empty")
	}
	work, err := fpDeriveWorkKey(cred, sinf)
	if err != nil {
		t.Fatalf("fpDeriveWorkKey(440 priv): %v", err)
	}
	if hex.EncodeToString(work[:]) != "101112131415161718191a1b1c1d1e1f" {
		t.Fatalf("work key mismatch: %x", work)
	}
}
