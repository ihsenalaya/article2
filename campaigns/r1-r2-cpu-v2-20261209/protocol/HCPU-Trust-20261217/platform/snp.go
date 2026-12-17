// Package platform contains offline checks, not a production attestation authority.
package platform

import (
	"bytes"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	pb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/verify"
	"github.com/google/go-sev-guest/verify/trust"
)

// VerifySNPSignature validates a VCEK chain against the module's embedded
// AMD roots, report signature, chip/TCB and exact expected report data.
// A snapshot has no current revocation status or HCL/AK linkage. Do not
// authorize a session from this check. No KDS traffic is permitted.
func VerifySNPSignature(raw, vcek, expected []byte, product string, at time.Time) error {
	if at.IsZero() || len(expected) != 64 || len(raw) != abi.ReportSize {
		return errors.New("invalid SNP input")
	}
	var bundle []byte
	switch product {
	case "Milan":
		bundle = trust.AskArkMilanVcekBytes
	case "Genoa":
		bundle = trust.AskArkGenoaVcekBytes
	default:
		return errors.New("unapproved product")
	}
	root := trust.AMDRootCertsProduct(product)
	if err := root.FromKDSCertBytes(bundle); err != nil {
		return err
	}
	report, err := abi.ReportToProto(raw)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(vcek)
	if err != nil {
		return err
	}
	ext, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		return err
	}
	if !bytes.Equal(ext.HWID, report.ChipId) || uint64(ext.TCBVersion) != report.ReportedTcb || !bytes.Equal(expected, report.ReportData) {
		return errors.New("SNP HWID, TCB or report data mismatch")
	}
	productInfo, err := kds.ParseProductLine(product)
	if err != nil {
		return err
	}
	att := &pb.Attestation{Report: report, Product: productInfo, CertificateChain: &pb.CertificateChain{VcekCert: vcek, ArkCert: root.ProductCerts.Ark.Raw, AskCert: root.ProductCerts.Ask.Raw}}
	opts := &verify.Options{DisableCertFetching: true, Now: at, Product: productInfo, TrustedRoots: map[string][]*trust.AMDRootCerts{product: {root}}}
	if err = verify.SnpAttestation(att, opts); err != nil {
		return err
	}
	return verify.SnpReportSignature(raw, cert)
}
