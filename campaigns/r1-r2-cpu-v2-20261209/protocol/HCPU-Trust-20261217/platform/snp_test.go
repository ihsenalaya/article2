package platform

import (
	"github.com/google/go-sev-guest/verify/testdata"
	"testing"
	"time"
)

func TestPublishedSNPRecord(t *testing.T) {
	at := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []string{"original", "wrong-root", "signature", "measurement", "wrong-data", "wrong-VCEK", "expired"} {
		t.Run(tc, func(t *testing.T) {
			raw := append([]byte(nil), testdata.AttestationBytes...)
			cert := append([]byte(nil), testdata.VcekBytes...)
			nonce := make([]byte, 64)
			copy(nonce, []byte{1, 2, 3, 4, 5})
			product := "Milan"
			when := at
			switch tc {
			case "signature":
				raw[672] ^= 1
			case "measurement":
				raw[144] ^= 1
			case "wrong-root":
				product = "Genoa"
			case "wrong-data":
				nonce[0] ^= 1
			case "wrong-VCEK":
				cert[len(cert)-1] ^= 1
			case "expired":
				when = at.AddDate(40, 0, 0)
			}
			err := VerifySNPSignature(raw, cert, nonce, product, when)
			if (err == nil) != (tc == "original") {
				t.Fatalf("incorrect verdict: %v", err)
			}
		})
	}
}
