package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/LORE-AILabs/tsgateway/internal/fsutil"
)

// dpapiMasterPrefix marks a master token file whose payload is the token
// encrypted with Windows DPAPI (CryptProtectData, current-user scope),
// written by builds up to v0.8.1-13. The payload encoding was not recorded;
// both base64 and hex encodings of the blob are accepted.
const dpapiMasterPrefix = "tgw-dpapi-v1"

var errInvalidDPAPIData = errors.New("invalid DPAPI master token data")

// dpapiBlobSignature is the fixed header of a CryptProtectData blob:
// version DWORD 1 followed by the DPAPI provider GUID. It disambiguates
// payloads that are valid as both hex and base64.
var dpapiBlobSignature = []byte{
	0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf,
	0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
}

func decodeDPAPIBlob(payload string) ([]byte, error) {
	payload = strings.TrimLeft(strings.TrimSpace(payload), ":= \t\r\n")
	if payload == "" {
		return nil, errors.New("empty dpapi payload")
	}
	var candidates [][]byte
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		if blob, err := enc.DecodeString(payload); err == nil && len(blob) > 0 {
			candidates = append(candidates, blob)
		}
	}
	if blob, err := hex.DecodeString(payload); err == nil && len(blob) > 0 {
		candidates = append(candidates, blob)
	}
	for _, blob := range candidates {
		if bytes.HasPrefix(blob, dpapiBlobSignature) {
			return blob, nil
		}
	}
	return nil, errors.New("invalid dpapi encoding or header")
}

func readDPAPIMaster(payload string, unprotect func([]byte) (string, error)) (string, error) {
	blob, err := decodeDPAPIBlob(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInvalidDPAPIData, err)
	}
	plain, err := unprotect(blob)
	if err != nil {
		// A Windows error can also mean a different user, missing entropy
		// or a temporary failure. It is not proof that the file is corrupt.
		return "", err
	}
	token := strings.TrimSpace(plain)
	if !MasterTokenPattern.MatchString(token) {
		return "", errInvalidDPAPIData
	}
	return token, nil
}

// Keep the original in place until the verifier replaces it atomically.
func backupDPAPIMaster(path string, raw []byte) error {
	base := path + ".dpapi-unreadable.bak"
	name := base
	for i := 1; ; i++ {
		f, err := fsutil.OpenPrivateFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
		if os.IsExist(err) {
			name = fmt.Sprintf("%s.%d", base, i)
			continue
		}
		if err != nil {
			return err
		}
		_, err = f.Write(raw)
		if err == nil {
			err = f.Sync()
		}
		if err := errors.Join(err, f.Close()); err != nil {
			_ = os.Remove(name)
			return err
		}
		return nil
	}
}
