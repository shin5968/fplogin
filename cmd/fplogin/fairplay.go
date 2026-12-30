package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	fpPageSize     = 4096
	fpArm64CPU     = 0x0100000C
	lcEncInfo64    = 0x2C
	lcCodeSig      = 0x1D
	csMagicCD      = 0xFADE0C02
	csMagicEmbed   = 0xFADE0CC0
	fpModelKeyMask = 0x30
)

var (
	fpRoundSelectors = [4][4][2]int{
		{{0, 1}, {2, 3}, {4, 5}, {6, 7}},
		{{2, 1}, {0, 3}, {4, 7}, {6, 5}},
		{{2, 0}, {4, 1}, {6, 3}, {7, 5}},
		{{1, 2}, {4, 0}, {7, 3}, {5, 6}},
	}
	fpRoundConstants = [4]uint32{0x68547C2E, 0x7E05E1DE, 0xD495038B, 0x0AB24ADD}
	fpFinalSelectors = [4][4]int{{0, 1, 2, 3}, {0, 2, 4, 6}, {0, 3, 5, 7}, {4, 5, 6, 7}}
	fpFinalConstants = [4]uint32{0x5B7198C7, 0xEB5DE22C, 0x0F8AA8FA, 0xF6E1BB3F}
)

type decryptReport struct {
	Binaries int
	Pages    int
}

type verifyReport struct {
	Binaries         int
	VerifiedBinaries int
	Pages            int
	MismatchedPages  int
}

type fpMachOSlice struct {
	base, size             int
	cpu, subtype           uint32
	cryptoff, cryptsize    uint32
	cryptid                uint32
	cryptidOffset          int
}

type fpSupfRecord struct {
	wrapped [16]byte
	iv      [16]byte
}

type fpAtom struct {
	tag        string
	start, end int
}

func fpXor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func fpAesCBC(key, iv, data []byte, encrypt bool) ([]byte, error) {
	if len(key) != 16 || len(iv) != 16 || len(data) == 0 || len(data)%16 != 0 {
		return nil, errors.New("invalid AES-CBC parameters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	}
	return out, nil
}

func fpAesECBEncryptBlock(key, block []byte) ([]byte, error) {
	if len(key) != 16 || len(block) != 16 {
		return nil, errors.New("invalid AES-ECB parameters")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	c.Encrypt(out, block)
	return out, nil
}

func fpAtoms(data []byte, start, end int) ([]fpAtom, error) {
	var out []fpAtom
	for pos := start; pos < end; {
		if pos+8 > end {
			return nil, errors.New("truncated atom")
		}
		size := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		if size < 8 || pos+size > end {
			return nil, errors.New("invalid atom size")
		}
		out = append(out, fpAtom{string(data[pos+4 : pos+8]), pos + 8, pos + size})
		pos += size
	}
	return out, nil
}

func fpParseSinf(data []byte) (map[string][]byte, error) {
	roots, err := fpAtoms(data, 0, len(data))
	if err != nil {
		return nil, err
	}
	if len(roots) != 1 || roots[0].tag != "sinf" {
		return nil, errors.New("expected outer sinf atom")
	}
	children, err := fpAtoms(data, roots[0].start, roots[0].end)
	if err != nil {
		return nil, err
	}
	schi := -1
	for i, atom := range children {
		if atom.tag == "schi" {
			if schi >= 0 {
				return nil, errors.New("multiple schi containers")
			}
			schi = i
		}
	}
	if schi < 0 {
		return nil, errors.New("no schi container")
	}
	fields := make(map[string][]byte)
	fieldsAtoms, err := fpAtoms(data, children[schi].start, children[schi].end)
	if err != nil {
		return nil, err
	}
	for _, atom := range fieldsAtoms {
		fields[atom.tag] = data[atom.start:atom.end]
	}
	return fields, nil
}

func fpDeriveWorkKey(credential, sinf []byte) ([16]byte, error) {
	var work [16]byte
	if len(credential) != 16 {
		return work, errors.New("credential must be 16 bytes")
	}
	fields, err := fpParseSinf(sinf)
	if err != nil {
		return work, err
	}
	nameField, ok := fields["name"]
	if !ok {
		return work, errors.New("SINF missing name")
	}
	name := nameField
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	iviv := fields["iviv"]
	priv := fields["priv"]
	if len(iviv) != 16 {
		return work, errors.New("SINF iviv must be 16 bytes")
	}
	if len(priv) == 440 {
		if !bytes.Equal(priv[len(priv)-8:], make([]byte, 8)) {
			return work, errors.New("440-byte priv record lacks zero trailer")
		}
		priv = priv[:len(priv)-8] // 432-byte encrypted record
	}
	if len(priv) != 448 && len(priv) != 432 {
		return work, fmt.Errorf("unsupported SINF priv length %d", len(priv))
	}
	iv := md5.Sum(append(append([]byte(nil), name...), iviv...))
	key := fpXor(credential, bytes.Repeat([]byte{fpModelKeyMask}, 16))
	clear, err := fpAesCBC(key, iv[:], priv, false)
	if err != nil {
		return work, err
	}
	if string(clear[0:4]) != "itun" || string(clear[20:24]) != "key " || string(clear[44:48]) != "iviv" {
		return work, errors.New("credential does not decode this SINF priv record")
	}
	copy(work[:], clear[24:40])
	return work, nil
}

func fpParseSUPF(data []byte) (map[[2]uint32][]fpSupfRecord, error) {
	if len(data) < 12 || (data[0] != 3 && data[0] != 5) ||
		!(bytes.Equal(data[1:4], []byte("507")) || bytes.Equal(data[1:4], []byte("510")) || bytes.Equal(data[1:4], []byte("612"))) {
		return nil, errors.New("unsupported SUPF format")
	}
	headerSize := 12
	if data[0] == 3 {
		headerSize = 32
	}
	count := int(binary.BigEndian.Uint32(data[8:12]))
	if count <= 0 || count > 64 {
		return nil, errors.New("invalid SUPF architecture count")
	}
	out := make(map[[2]uint32][]fpSupfRecord)
	pos := 12
	for i := 0; i < count; i++ {
		if pos+4+headerSize > len(data) {
			return nil, errors.New("truncated SUPF architecture header")
		}
		length := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		cpu := binary.BigEndian.Uint32(data[pos+4 : pos+8])
		subtype := binary.BigEndian.Uint32(data[pos+8 : pos+12])
		if length < headerSize || pos+4+length > len(data) {
			return nil, errors.New("invalid SUPF architecture length")
		}
		pages := int(binary.BigEndian.Uint32(data[pos+headerSize : pos+headerSize+4]))
		start := pos + 4 + headerSize
		if pages < 0 || start+pages*32 > pos+4+length {
			return nil, errors.New("SUPF page records incomplete")
		}
		records := make([]fpSupfRecord, pages)
		for p := 0; p < pages; p++ {
			raw := data[start+p*32 : start+(p+1)*32]
			copy(records[p].wrapped[:], raw[:16])
			copy(records[p].iv[:], raw[16:32])
		}
		out[[2]uint32{cpu, subtype}] = records
		pos += 4 + length
	}
	return out, nil
}

func fpParseSlice(data []byte, base, size int) (*fpMachOSlice, error) {
	if base+32 > len(data) || !bytes.Equal(data[base:base+4], []byte{0xcf, 0xfa, 0xed, 0xfe}) {
		return nil, nil
	}
	magic := binary.LittleEndian.Uint32(data[base : base+4])
	cpu := binary.LittleEndian.Uint32(data[base+4 : base+8])
	subtype := binary.LittleEndian.Uint32(data[base+8 : base+12])
	ncmds := int(binary.LittleEndian.Uint32(data[base+16 : base+20]))
	sizeofcmds := int(binary.LittleEndian.Uint32(data[base+20 : base+24]))
	if magic != 0xFEEDFACF || ncmds > 1000 {
		return nil, errors.New("invalid 64-bit Mach-O header")
	}
	pos, end := base+32, base+32+sizeofcmds
	if end > base+size {
		return nil, errors.New("load commands exceed slice")
	}
	var found *fpMachOSlice
	for i := 0; i < ncmds; i++ {
		if pos+8 > end {
			return nil, errors.New("truncated load command")
		}
		cmd := binary.LittleEndian.Uint32(data[pos : pos+4])
		cmdsize := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		if cmdsize < 8 || pos+cmdsize > end {
			return nil, errors.New("invalid load command size")
		}
		if cmd == lcEncInfo64 {
			if cmdsize < 24 {
				return nil, errors.New("short LC_ENCRYPTION_INFO_64")
			}
			if found != nil {
				return nil, errors.New("multiple encryption commands in one slice")
			}
			found = &fpMachOSlice{
				base: base, size: size, cpu: cpu, subtype: subtype,
				cryptoff: binary.LittleEndian.Uint32(data[pos+8 : pos+12]),
				cryptsize: binary.LittleEndian.Uint32(data[pos+12 : pos+16]),
				cryptid: binary.LittleEndian.Uint32(data[pos+16 : pos+20]),
				cryptidOffset: pos + 16,
			}
		}
		pos += cmdsize
	}
	if found == nil || found.cryptid == 0 {
		return nil, nil
	}
	if found.cryptid != 1 || found.cryptsize == 0 || found.cryptsize%fpPageSize != 0 {
		return nil, fmt.Errorf("unsupported cryptid/cryptsize %d/%d", found.cryptid, found.cryptsize)
	}
	if found.cryptidOffset >= found.base+int(found.cryptoff) {
		return nil, errors.New("encryption command overlaps encrypted range")
	}
	if int(found.cryptoff)+int(found.cryptsize) > size {
		return nil, errors.New("encrypted range exceeds slice")
	}
	return found, nil
}

func fpMachOSlices(data []byte) ([]fpMachOSlice, error) {
	if len(data) < 4 {
		return nil, nil
	}
	var entries [][2]int
	switch {
	case bytes.Equal(data[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}):
		entries = append(entries, [2]int{0, len(data)})
	case bytes.Equal(data[:4], []byte{0xca, 0xfe, 0xba, 0xbe}):
		count := int(binary.BigEndian.Uint32(data[4:8]))
		if count <= 0 || count > 32 || 8+count*20 > len(data) {
			return nil, errors.New("invalid FAT32 table")
		}
		for i := 0; i < count; i++ {
			off := int(binary.BigEndian.Uint32(data[8+i*20+8 : 8+i*20+12]))
			size := int(binary.BigEndian.Uint32(data[8+i*20+12 : 8+i*20+16]))
			entries = append(entries, [2]int{off, size})
		}
	case bytes.Equal(data[:4], []byte{0xca, 0xfe, 0xba, 0xbf}):
		count := int(binary.BigEndian.Uint32(data[4:8]))
		if count <= 0 || count > 32 || 8+count*32 > len(data) {
			return nil, errors.New("invalid FAT64 table")
		}
		for i := 0; i < count; i++ {
			off := int(binary.BigEndian.Uint64(data[8+i*32+8 : 8+i*32+16]))
			size := int(binary.BigEndian.Uint64(data[8+i*32+16 : 8+i*32+24]))
			entries = append(entries, [2]int{off, size})
		}
	default:
		return nil, nil
	}
	var slices []fpMachOSlice
	for _, entry := range entries {
		base, size := entry[0], entry[1]
		if base+size > len(data) {
			return nil, errors.New("slice exceeds file")
		}
		info, err := fpParseSlice(data, base, size)
		if err != nil {
			return nil, err
		}
		if info != nil {
			slices = append(slices, *info)
		}
	}
	return slices, nil
}

func fpMixFinish(state [8]uint16) [8]uint16 {
	src := state
	for round := 0; round < 4; round++ {
		var dst [8]uint16
		for p := 0; p < 4; p++ {
			pair := fpRoundSelectors[round][p]
			mixed := uint32(src[pair[0]]) + uint32(src[pair[1]])
			square := uint64(mixed) * uint64(mixed)
			x := uint32(square) ^ (mixed >> 16) ^ fpRoundConstants[p]
			dst[p*2] = uint16(x)
			dst[p*2+1] = uint16(x >> 16)
		}
		src = dst
	}
	var dst [8]uint16
	for q := 0; q < 4; q++ {
		quad := fpFinalSelectors[q]
		a := uint32(src[quad[1]])<<16 | uint32(src[quad[0]])
		b := uint32(src[quad[3]])<<16 | uint32(src[quad[2]])
		mixed := a + b
		square := uint64(mixed) * uint64(mixed)
		x := uint32(square) ^ uint32(square>>32) ^ fpFinalConstants[q]
		dst[q*2] = uint16(x)
		dst[q*2+1] = uint16(x >> 16)
	}
	for i := range state {
		dst[i] ^= state[i]
	}
	return dst
}

func fpXorState(a, b [8]uint16) [8]uint16 {
	var out [8]uint16
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func fpDerivePageKey(work [16]byte, wrapped [16]byte, absolutePageIndex uint32) ([16]byte, error) {
	var key [16]byte
	var pageOffset [8]byte
	binary.BigEndian.PutUint64(pageOffset[:], uint64(absolutePageIndex)<<12)
	first := append(append([]byte(nil), wrapped[8:16]...), pageOffset[:]...)
	second := wrapped[:]
	third := append(append([]byte(nil), pageOffset[:]...), wrapped[:8]...)
	var blocks [3][8]uint16
	for i, src := range [][]byte{first, second, third} {
		encrypted, err := fpAesECBEncryptBlock(work[:], src)
		if err != nil {
			return key, err
		}
		for j := 0; j < 8; j++ {
			blocks[i][j] = binary.BigEndian.Uint16(encrypted[j*2 : j*2+2])
		}
	}
	a := fpMixFinish(blocks[0])
	ab := fpMixFinish(fpXorState(a, blocks[1]))
	abc := fpMixFinish(fpXorState(ab, blocks[2]))
	for j := 0; j < 8; j++ {
		binary.BigEndian.PutUint16(key[j*2:j*2+2], abc[j])
	}
	return key, nil
}

func fpDecryptMacho(data []byte, work [16]byte, supf []byte) ([]byte, int, error) {
	slices, err := fpMachOSlices(data)
	if err != nil {
		return nil, 0, err
	}
	if len(slices) == 0 {
		return nil, 0, errors.New("no encrypted slices found")
	}
	supfRecords, err := fpParseSUPF(supf)
	if err != nil {
		return nil, 0, err
	}
	result := append([]byte(nil), data...)
	totalPages := 0
	for _, slice := range slices {
		pageCount := int(slice.cryptsize / fpPageSize)
		records, ok := supfRecords[[2]uint32{slice.cpu, slice.subtype}]
		if !ok || len(records) < pageCount {
			return nil, 0, fmt.Errorf("SUPF has no records for cpu=%#x subtype=%#x", slice.cpu, slice.subtype)
		}
		firstAbs := (slice.base + int(slice.cryptoff)) / fpPageSize
		for local := 0; local < pageCount; local++ {
			pageKey, err := fpDerivePageKey(work, records[local].wrapped, uint32(firstAbs+local))
			if err != nil {
				return nil, 0, err
			}
			start := slice.base + int(slice.cryptoff) + local*fpPageSize
			page := result[start : start+fpPageSize]
			clear, err := fpAesCBC(pageKey[:], records[local].iv[:], page, false)
			if err != nil {
				return nil, 0, err
			}
			copy(result[start:start+fpPageSize], clear)
			totalPages++
		}
		binary.LittleEndian.PutUint32(result[slice.cryptidOffset:slice.cryptidOffset+4], 0)
	}
	return result, totalPages, nil
}

func fpSupfEntries(names map[string]bool) []string {
	byBinary := make(map[string]string)
	for name := range names {
		if strings.HasSuffix(name, ".v5.supf") {
			byBinary[strings.TrimSuffix(name, ".v5.supf")] = name
		} else if strings.HasSuffix(name, ".supf") {
			stem := strings.TrimSuffix(name, ".supf")
			if _, exists := byBinary[stem]; !exists {
				byBinary[stem] = name
			}
		}
	}
	out := make([]string, 0, len(byBinary))
	for _, name := range byBinary {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func fpEnclosingAppSinf(names map[string]bool, bundle string) string {
	parts := strings.Split(bundle, "/")
	for depth := len(parts); depth > 0; depth-- {
		prefix := strings.Join(parts[:depth], "/")
		if !strings.HasSuffix(prefix, ".app") {
			continue
		}
		scInfo := prefix + "/SC_Info/"
		var candidates []string
		for name := range names {
			if strings.HasPrefix(name, scInfo) && strings.HasSuffix(name, ".sinf") && strings.Count(name, "/") == strings.Count(scInfo, "/") {
				candidates = append(candidates, name)
			}
		}
		if len(candidates) == 0 {
			continue
		}
		sort.Strings(candidates)
		appName := strings.TrimSuffix(filepath.Base(prefix), filepath.Ext(prefix))
		for _, suffix := range []string{".sinf", ".v4.sinf"} {
			for _, name := range candidates {
				if filepath.Base(name) == appName+suffix {
					return name
				}
			}
		}
		for _, name := range candidates {
			if !strings.HasSuffix(name, ".v4.sinf") {
				return name
			}
		}
		return candidates[0]
	}
	return ""
}

func decryptIPAFile(ipaPath, outputPath string, credentials [][]byte, overwrite bool) (decryptReport, error) {
	var report decryptReport
	for _, credential := range credentials {
		if len(credential) != 16 {
			return report, fmt.Errorf("credential must be 16 bytes, got %d", len(credential))
		}
	}
	if len(credentials) == 0 {
		return report, errors.New("no credential supplied")
	}
	if _, err := os.Stat(outputPath); err == nil && !overwrite {
		return report, fmt.Errorf("output already exists: %s", outputPath)
	}
	reader, err := zip.OpenReader(ipaPath)
	if err != nil {
		return report, err
	}
	defer reader.Close()

	names := make(map[string]bool, len(reader.File))
	byName := make(map[string]*zip.File, len(reader.File))
	for _, f := range reader.File {
		if names[f.Name] {
			return report, errors.New("input ZIP has duplicate member names")
		}
		names[f.Name] = true
		byName[f.Name] = f
	}
	type workItem struct {
		binaryPath, sinfPath string
		source, sinf, supf   []byte
	}
	var items []workItem
	for _, supfPath := range fpSupfEntries(names) {
		sep := strings.LastIndex(supfPath, "/SC_Info/")
		if sep < 0 {
			return report, fmt.Errorf("SUPF outside SC_Info: %s", supfPath)
		}
		bundle := supfPath[:sep]
		filename := supfPath[sep+len("/SC_Info/"):]
		isV5 := strings.HasSuffix(filename, ".v5.supf")
		var stem string
		if isV5 {
			stem = strings.TrimSuffix(filename, ".v5.supf")
		} else {
			stem = strings.TrimSuffix(filename, ".supf")
		}
		binaryPath := bundle + "/" + stem
		if !names[binaryPath] {
			return report, fmt.Errorf("SUPF lacks binary: %s", supfPath)
		}
		source, err := fpReadZipFile(byName[binaryPath])
		if err != nil {
			return report, err
		}
		slices, err := fpMachOSlices(source)
		if err != nil {
			return report, fmt.Errorf("%s: %w", binaryPath, err)
		}
		if len(slices) == 0 {
			continue
		}
		sinfCandidates := []string{bundle + "/SC_Info/" + stem + ".sinf"}
		if isV5 {
			sinfCandidates = []string{bundle + "/SC_Info/" + stem + ".v4.sinf", bundle + "/SC_Info/" + stem + ".sinf"}
		}
		sinfPath := ""
		for _, candidate := range sinfCandidates {
			if names[candidate] {
				sinfPath = candidate
				break
			}
		}
		if sinfPath == "" {
			sinfPath = fpEnclosingAppSinf(names, bundle)
		}
		if sinfPath == "" {
			return report, fmt.Errorf("SUPF lacks SINF: %s", supfPath)
		}
		sinfData, err := fpReadZipFile(byName[sinfPath])
		if err != nil {
			return report, err
		}
		supfData, err := fpReadZipFile(byName[supfPath])
		if err != nil {
			return report, err
		}
		items = append(items, workItem{binaryPath, sinfPath, source, sinfData, supfData})
	}
	if len(items) == 0 {
		return report, errors.New("no encrypted arm64 binaries with supported SINF/SUPF")
	}
	replacements := make(map[string][]byte)
	for _, item := range items {
		var work [16]byte
		var lastErr error
		found := false
		for _, credential := range credentials {
			work, lastErr = fpDeriveWorkKey(credential, item.sinf)
			if lastErr == nil {
				found = true
				break
			}
		}
		if !found {
			return report, fmt.Errorf("no credential unwraps %s: %v", item.sinfPath, lastErr)
		}
		clear, pages, err := fpDecryptMacho(item.source, work, item.supf)
		if err != nil {
			return report, fmt.Errorf("%s: %w", item.binaryPath, err)
		}
		replacements[item.binaryPath] = clear
		report.Binaries++
		report.Pages += pages
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return report, err
	}
	tempFile, err := os.CreateTemp(filepath.Dir(outputPath), ".fplogin-ipa-*")
	if err != nil {
		return report, err
	}
	tempName := tempFile.Name()
	defer os.Remove(tempName)
	writer := zip.NewWriter(tempFile)
	for _, f := range reader.File {
		if data, ok := replacements[f.Name]; ok {
			header := zip.FileHeader{
				Name:          f.Name,
				Method:        zip.Deflate,
				Modified:      f.Modified,
				ExternalAttrs: f.ExternalAttrs,
			}
			w, err := writer.CreateHeader(&header)
			if err != nil {
				writer.Close()
				tempFile.Close()
				return report, err
			}
			if _, err := w.Write(data); err != nil {
				writer.Close()
				tempFile.Close()
				return report, err
			}
			continue
		}
		header := f.FileHeader
		rc, err := f.Open()
		if err != nil {
			writer.Close()
			tempFile.Close()
			return report, err
		}
		w, err := writer.CreateHeader(&header)
		if err != nil {
			rc.Close()
			writer.Close()
			tempFile.Close()
			return report, err
		}
		_, copyErr := io.Copy(w, rc)
		rc.Close()
		if copyErr != nil {
			writer.Close()
			tempFile.Close()
			return report, copyErr
		}
	}
	if err := writer.Close(); err != nil {
		tempFile.Close()
		return report, err
	}
	if err := tempFile.Sync(); err != nil {
		tempFile.Close()
		return report, err
	}
	if err := tempFile.Close(); err != nil {
		return report, err
	}
	if err := os.Rename(tempName, outputPath); err != nil {
		return report, err
	}
	return report, nil
}

func fpReadZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func fpHashForCodeDirectory(hashType byte, hashSize int) (func([]byte) []byte, bool) {
	var h func() hash.Hash
	switch hashType {
	case 1:
		h = sha1.New
	case 2:
		h = sha256.New
	case 3:
		h = sha256.New
	case 4:
		h = sha512.New384
	case 5:
		h = sha512.New
	default:
		return nil, false
	}
	return func(data []byte) []byte {
		hasher := h()
		hasher.Write(data)
		sum := hasher.Sum(nil)
		if hashSize > 0 && hashSize < len(sum) {
			sum = sum[:hashSize]
		}
		return sum
	}, true
}

func fpVerifySlice(data []byte, base, size int) (checked, bad int) {
	if base+32 > len(data) || !bytes.Equal(data[base:base+4], []byte{0xcf, 0xfa, 0xed, 0xfe}) {
		return 0, 0
	}
	ncmds := int(binary.LittleEndian.Uint32(data[base+16 : base+20]))
	sizeofcmds := int(binary.LittleEndian.Uint32(data[base+20 : base+24]))
	pos, end := base+32, base+32+sizeofcmds
	if end > len(data) {
		return 0, 0
	}
	var sigOff, sigSize int
	found := false
	for i := 0; i < ncmds; i++ {
		if pos+8 > end {
			break
		}
		cmd := binary.LittleEndian.Uint32(data[pos : pos+4])
		cmdsize := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		if cmdsize < 8 || pos+cmdsize > end {
			break
		}
		if cmd == lcCodeSig && cmdsize >= 16 {
			sigOff = int(binary.LittleEndian.Uint32(data[pos+8 : pos+12]))
			sigSize = int(binary.LittleEndian.Uint32(data[pos+12 : pos+16]))
			found = true
			break
		}
		pos += cmdsize
	}
	if !found || sigSize < 12 || base+sigOff+sigSize > len(data) {
		return 0, 0
	}
	blob := data[base+sigOff : base+sigOff+sigSize]
	if binary.BigEndian.Uint32(blob[0:4]) != csMagicEmbed {
		return 0, 0
	}
	count := int(binary.BigEndian.Uint32(blob[8:12]))
	for i := 0; i < count; i++ {
		entry := 12 + i*8
		if entry+8 > len(blob) {
			break
		}
		cdOff := int(binary.BigEndian.Uint32(blob[entry+4 : entry+8]))
		if cdOff+96 > len(blob) || binary.BigEndian.Uint32(blob[cdOff:cdOff+4]) != csMagicCD {
			continue
		}
		version := binary.BigEndian.Uint32(blob[cdOff+8 : cdOff+12])
		if version < 0x20500 {
			continue
		}
		nCode := int(binary.BigEndian.Uint32(blob[cdOff+28 : cdOff+32]))
		codeLimit := int(binary.BigEndian.Uint32(blob[cdOff+32 : cdOff+36]))
		hashSize := int(blob[cdOff+36])
		hashType := blob[cdOff+37]
		pageShift := blob[cdOff+39]
		preOffset := int(binary.BigEndian.Uint32(blob[cdOff+92 : cdOff+96]))
		if preOffset == 0 || hashSize == 0 {
			continue
		}
		hashFn, ok := fpHashForCodeDirectory(hashType, hashSize)
		if !ok {
			continue
		}
		pageSize := fpPageSize
		if pageShift > 0 && pageShift < 31 {
			pageSize = 1 << pageShift
		}
		preStart := cdOff + preOffset
		if preStart+nCode*hashSize > len(blob) || codeLimit > size {
			continue
		}
		for index := 0; index < nCode; index++ {
			pageStart := base + index*pageSize
			pageEnd := base + index*pageSize + pageSize
			if limit := base + codeLimit; pageEnd > limit {
				pageEnd = limit
			}
			if pageEnd > len(data) || pageStart >= pageEnd {
				continue
			}
			digest := hashFn(data[pageStart:pageEnd])
			stored := blob[preStart+index*hashSize : preStart+(index+1)*hashSize]
			checked++
			if !bytes.Equal(digest, stored) {
				bad++
			}
		}
	}
	return checked, bad
}

func verifyPlaintextIPA(ipaPath string) (verifyReport, error) {
	var report verifyReport
	reader, err := zip.OpenReader(ipaPath)
	if err != nil {
		return report, err
	}
	defer reader.Close()
	for _, f := range reader.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return report, err
		}
		head := make([]byte, 4)
		_, readErr := io.ReadFull(rc, head)
		if readErr != nil {
			rc.Close()
			continue
		}
		isThin := bytes.Equal(head, []byte{0xcf, 0xfa, 0xed, 0xfe})
		isFat32 := bytes.Equal(head, []byte{0xca, 0xfe, 0xba, 0xbe})
		isFat64 := bytes.Equal(head, []byte{0xca, 0xfe, 0xba, 0xbf})
		if !isThin && !isFat32 && !isFat64 {
			rc.Close()
			continue
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return report, err
		}
		data = append(head, data...)
		report.Binaries++
		var entries [][2]int
		if isThin {
			entries = append(entries, [2]int{0, len(data)})
		} else if isFat32 {
			count := int(binary.BigEndian.Uint32(data[4:8]))
			for i := 0; i < count && 8+(i+1)*20 <= len(data); i++ {
				off := int(binary.BigEndian.Uint32(data[8+i*20+8 : 8+i*20+12]))
				size := int(binary.BigEndian.Uint32(data[8+i*20+12 : 8+i*20+16]))
				entries = append(entries, [2]int{off, size})
			}
		} else {
			count := int(binary.BigEndian.Uint32(data[4:8]))
			for i := 0; i < count && 8+(i+1)*32 <= len(data); i++ {
				off := int(binary.BigEndian.Uint64(data[8+i*32+8 : 8+i*32+16]))
				size := int(binary.BigEndian.Uint64(data[8+i*32+16 : 8+i*32+24]))
				entries = append(entries, [2]int{off, size})
			}
		}
		binChecked := 0
		for _, entry := range entries {
			checked, bad := fpVerifySlice(data, entry[0], entry[1])
			binChecked += checked
			report.Pages += checked
			report.MismatchedPages += bad
		}
		if binChecked > 0 {
			report.VerifiedBinaries++
		}
	}
	return report, nil
}

func fpEnsureMarker(sinfName string, work [16]byte, credential []byte, iviv []byte) []byte {
	clear := make([]byte, 448)
	copy(clear[0:4], "itun")
	copy(clear[20:24], "key ")
	copy(clear[24:40], work[:])
	copy(clear[44:48], "iviv")
	iv := md5.Sum(append(append([]byte(nil), sinfName...), iviv...))
	key := fpXor(credential, bytes.Repeat([]byte{fpModelKeyMask}, 16))
	priv, _ := fpAesCBC(key, iv[:], clear, true)
	atom := func(tag string, body []byte) []byte {
		out := make([]byte, 8+len(body))
		binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
		copy(out[4:8], tag)
		copy(out[8:], body)
		return out
	}
	schi := atom("name", append([]byte(sinfName), 0))
	schi = append(schi, atom("iviv", iviv)...)
	schi = append(schi, atom("priv", priv)...)
	return atom("sinf", atom("schi", schi))
}

func fairplaySelftest(tempDir string) bool {
	credential := make([]byte, 16)
	for i := range credential {
		credential[i] = byte(i)
	}
	var work [16]byte
	for i := range work {
		work[i] = byte(0x30 + i)
	}
	iviv := make([]byte, 16)
	for i := range iviv {
		iviv[i] = byte(0x90 + i)
	}
	sinf := fpEnsureMarker("TestApp", work, credential, iviv)

	wrapped := make([]byte, 16)
	iv := make([]byte, 16)
	for i := range wrapped {
		wrapped[i] = byte(0x40 + i)
		iv[i] = byte(0x70 + i)
	}
	var wrappedArr, ivArr [16]byte
	copy(wrappedArr[:], wrapped)
	copy(ivArr[:], iv)
	const cryptoff = 0x4000
	pageKey, err := fpDerivePageKey(work, wrappedArr, cryptoff/fpPageSize)
	if err != nil {
		fmt.Printf("FAIL fairplay selftest page key: %v\n", err)
		return false
	}
	plain := make([]byte, fpPageSize)
	copy(plain, "FAIRPLAY-LAB-PLAINTEXT:TestApp:page0\n")
	for i := 37; i < len(plain); i++ {
		plain[i] = byte(i * 7)
	}
	cipherPage, err := fpAesCBC(pageKey[:], ivArr[:], plain, true)
	if err != nil {
		fmt.Printf("FAIL fairplay selftest encrypt: %v\n", err)
		return false
	}
	macho := make([]byte, cryptoff+fpPageSize)
	binary.LittleEndian.PutUint32(macho[0:4], 0xFEEDFACF)
	binary.LittleEndian.PutUint32(macho[4:8], fpArm64CPU)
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

	ipaPath := filepath.Join(tempDir, "selftest.ipa")
	f, err := os.Create(ipaPath)
	if err != nil {
		fmt.Printf("FAIL fairplay selftest create: %v\n", err)
		return false
	}
	zw := zip.NewWriter(f)
	for name, data := range map[string][]byte{
		"Payload/TestApp.app/TestApp":           macho,
		"Payload/TestApp.app/SC_Info/TestApp.sinf": sinf,
		"Payload/TestApp.app/SC_Info/TestApp.supf": supf,
	} {
		w, _ := zw.Create(name)
		w.Write(data)
	}
	if err := zw.Close(); err != nil {
		f.Close()
		fmt.Printf("FAIL fairplay selftest zip: %v\n", err)
		return false
	}
	f.Close()

	outPath := filepath.Join(tempDir, "selftest.decrypted.ipa")
	report, err := decryptIPAFile(ipaPath, outPath, [][]byte{credential}, true)
	if err != nil || report.Binaries != 1 || report.Pages != 1 {
		fmt.Printf("FAIL fairplay selftest decrypt: %v %+v\n", err, report)
		return false
	}
	reader, err := zip.OpenReader(outPath)
	if err != nil {
		fmt.Printf("FAIL fairplay selftest reopen: %v\n", err)
		return false
	}
	defer reader.Close()
	for _, file := range reader.File {
		if file.Name == "Payload/TestApp.app/TestApp" {
			data, _ := fpReadZipFile(file)
			if len(data) != len(macho) || binary.LittleEndian.Uint32(data[48:52]) != 0 ||
				!bytes.Equal(data[cryptoff:cryptoff+len(plain)], plain) {
				fmt.Println("FAIL fairplay selftest: decrypted page or cryptid wrong")
				return false
			}
			return true
		}
	}
	fmt.Println("FAIL fairplay selftest: output binary missing")
	return false
}
