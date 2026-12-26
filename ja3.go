package tls_client

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"

	"github.com/bogdanfinn/tls-client/trust_anchors"
	tls "github.com/bogdanfinn/utls"
)

// extensionTrustAnchors is the trust_anchors extension Chrome 144 and later
// send. utls has no constant for it.
// https://source.chromium.org/search?q=TLSEXT_TYPE_trust_anchors
const extensionTrustAnchors uint16 = 0xca34

type CandidateCipherSuites struct {
	KdfId  string
	AeadId string
}

func GetSpecFactoryFromJa3String(ja3String string, supportedSignatureAlgorithms, supportedDelegatedCredentialsAlgorithms, supportedVersions, keyShareCurves, supportedProtocolsALPN, supportedProtocolsALPS []string, echCandidateCipherSuites []CandidateCipherSuites, candidatePayloads []uint16, certCompressionAlgorithms []string, recordSizeLimit uint16, trustAnchorsPayload string) (func() (tls.ClientHelloSpec, error), error) {
	if parts := strings.Count(ja3String, ",") + 1; parts < 5 {
		return nil, fmt.Errorf("%q is not a valid ja3 string: want 5 comma separated parts, got %d", ja3String, parts)
	}

	// One process keeps one anchor order, and the factory runs per ClientHello,
	// so the order is drawn here.
	var trustAnchors []byte

	if trustAnchorsPayload != "" {
		var err error

		trustAnchors, err = trust_anchors.BuildPayload(trustAnchorsPayload)
		if err != nil {
			return nil, fmt.Errorf("can not build the trust anchors extension: %w", err)
		}
	}

	return func() (tls.ClientHelloSpec, error) {
		var mappedSignatureAlgorithms []tls.SignatureScheme

		for _, supportedSignatureAlgorithm := range supportedSignatureAlgorithms {
			signatureAlgorithm, ok := signatureAlgorithms[supportedSignatureAlgorithm]
			if ok {
				mappedSignatureAlgorithms = append(mappedSignatureAlgorithms, signatureAlgorithm)
			} else {
				supportedSignatureAlgorithmAsUint, err := strconv.ParseUint(supportedSignatureAlgorithm, 16, 16)
				if err != nil {
					return tls.ClientHelloSpec{}, fmt.Errorf("%s is not a valid supportedSignatureAlgorithm", supportedSignatureAlgorithm)
				}

				mappedSignatureAlgorithms = append(mappedSignatureAlgorithms, tls.SignatureScheme(uint16(supportedSignatureAlgorithmAsUint)))
			}
		}

		var mappedDelegatedCredentialsAlgorithms []tls.SignatureScheme

		for _, supportedDelegatedCredentialsAlgorithm := range supportedDelegatedCredentialsAlgorithms {
			delegatedCredentialsAlgorithm, ok := delegatedCredentialsAlgorithms[supportedDelegatedCredentialsAlgorithm]
			if ok {
				mappedDelegatedCredentialsAlgorithms = append(mappedDelegatedCredentialsAlgorithms, delegatedCredentialsAlgorithm)
			} else {
				supportedDelegatedCredentialsAlgorithmAsUint, err := strconv.ParseUint(supportedDelegatedCredentialsAlgorithm, 16, 16)
				if err != nil {
					return tls.ClientHelloSpec{}, fmt.Errorf("%s is not a valid supportedDelegatedCredentialsAlgorithm", supportedDelegatedCredentialsAlgorithm)
				}

				mappedDelegatedCredentialsAlgorithms = append(mappedDelegatedCredentialsAlgorithms, tls.SignatureScheme(uint16(supportedDelegatedCredentialsAlgorithmAsUint)))
			}
		}

		var mappedHpkeSymmetricCipherSuites []tls.HPKESymmetricCipherSuite

		for _, echCandidateCipherSuites := range echCandidateCipherSuites {
			kdfId, ok1 := kdfIds[echCandidateCipherSuites.KdfId]

			aeadId, ok2 := aeadIds[echCandidateCipherSuites.AeadId]
			if ok1 && ok2 {
				mappedHpkeSymmetricCipherSuites = append(mappedHpkeSymmetricCipherSuites, tls.HPKESymmetricCipherSuite{
					KdfId:  kdfId,
					AeadId: aeadId,
				})
			} else {
				kdfId, err := strconv.ParseUint(echCandidateCipherSuites.KdfId, 16, 16)
				if err != nil {
					return tls.ClientHelloSpec{}, fmt.Errorf("%s is not a valid KdfId", echCandidateCipherSuites.KdfId)
				}

				aeadId, err := strconv.ParseUint(echCandidateCipherSuites.AeadId, 16, 16)
				if err != nil {
					return tls.ClientHelloSpec{}, fmt.Errorf("%s is not a valid aeadId", echCandidateCipherSuites.AeadId)
				}

				mappedHpkeSymmetricCipherSuites = append(mappedHpkeSymmetricCipherSuites, tls.HPKESymmetricCipherSuite{
					KdfId:  uint16(kdfId),
					AeadId: uint16(aeadId),
				})
			}
		}

		var mappedTlsVersions []uint16

		for _, version := range supportedVersions {
			mappedVersion, ok := tlsVersions[version]
			if ok {
				mappedTlsVersions = append(mappedTlsVersions, mappedVersion)
			}
		}

		var mappedKeyShares []tls.KeyShare

		for _, keyShareCurve := range keyShareCurves {
			resolvedKeyShare, ok := curves[keyShareCurve]

			if !ok {
				continue
			}

			mappedKeyShare := tls.KeyShare{Group: resolvedKeyShare}

			if keyShareCurve == "GREASE" {
				mappedKeyShare.Data = []byte{0}
			}

			mappedKeyShares = append(mappedKeyShares, mappedKeyShare)
		}

		var mappedCertCompressionAlgorithms []tls.CertCompressionAlgo

		for _, certCompressionAlgorithm := range certCompressionAlgorithms {
			compressionAlgo, ok := certCompression[certCompressionAlgorithm]
			if ok {
				mappedCertCompressionAlgorithms = append(mappedCertCompressionAlgorithms, compressionAlgo)
			}
		}

		return stringToSpec(ja3String, mappedSignatureAlgorithms, mappedDelegatedCredentialsAlgorithms, mappedTlsVersions, mappedKeyShares, mappedHpkeSymmetricCipherSuites, candidatePayloads, supportedProtocolsALPN, supportedProtocolsALPS, mappedCertCompressionAlgorithms, recordSizeLimit, trustAnchors)
	}, nil
}

func stringToSpec(ja3 string, signatureAlgorithms []tls.SignatureScheme, delegatedCredentialsAlgorithms []tls.SignatureScheme, tlsVersions []uint16, keyShares []tls.KeyShare, hpkeSymmetricCipherSuites []tls.HPKESymmetricCipherSuite, candidatePayloads []uint16, supportedProtocolsALPN, supportedProtocolsALPS []string, certCompressionAlgorithms []tls.CertCompressionAlgo, recordSizeLimit uint16, trustAnchors []byte) (tls.ClientHelloSpec, error) {
	extMap := getExtensionBaseMap()
	ja3StringParts := strings.Split(ja3, ",")

	ciphers := strings.Split(ja3StringParts[1], "-")
	extensions := strings.Split(ja3StringParts[2], "-")
	curves := strings.Split(ja3StringParts[3], "-")

	if len(curves) == 1 && curves[0] == "" {
		curves = []string{}
	}

	pointFormats := strings.Split(ja3StringParts[4], "-")
	if len(pointFormats) == 1 && pointFormats[0] == "" {
		pointFormats = []string{}
	}

	var targetCurves []tls.CurveID
	for _, c := range curves {
		cid, err := strconv.ParseUint(c, 10, 16)
		if err != nil {
			return tls.ClientHelloSpec{}, err
		}
		targetCurves = append(targetCurves, tls.CurveID(cid))
	}

	extMap[tls.ExtensionSupportedCurves] = &tls.SupportedCurvesExtension{Curves: targetCurves}

	// parse point formats
	var targetPointFormats []byte
	for _, p := range pointFormats {
		pid, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return tls.ClientHelloSpec{}, err
		}
		targetPointFormats = append(targetPointFormats, byte(pid))
	}

	if len(certCompressionAlgorithms) == 0 && strings.Contains(ja3StringParts[2], fmt.Sprintf("%d", tls.ExtensionCompressCertificate)) {
		fmt.Println("attention our ja3 defines ExtensionCompressCertificate but you did not specify certCompression")
	}

	if len(certCompressionAlgorithms) != 0 {
		extMap[tls.ExtensionCompressCertificate] = &tls.UtlsCompressCertExtension{Algorithms: certCompressionAlgorithms}
	}

	extMap[tls.ExtensionKeyShare] = &tls.KeyShareExtension{KeyShares: keyShares}
	extMap[tls.ExtensionSupportedPoints] = &tls.SupportedPointsExtension{SupportedPoints: targetPointFormats}
	extMap[tls.ExtensionECH] = &tls.GREASEEncryptedClientHelloExtension{
		CandidateCipherSuites: hpkeSymmetricCipherSuites,
		CandidatePayloadLens:  candidatePayloads,
	}
	extMap[tls.ExtensionSupportedVersions] = &tls.SupportedVersionsExtension{Versions: tlsVersions}
	extMap[tls.ExtensionSignatureAlgorithms] = &tls.SignatureAlgorithmsExtension{
		SupportedSignatureAlgorithms: signatureAlgorithms,
	}

	extMap[tls.ExtensionDelegatedCredentials] = &tls.DelegatedCredentialsExtension{
		SupportedSignatureAlgorithms: delegatedCredentialsAlgorithms,
	}

	extMap[tls.ExtensionALPN] = &tls.ALPNExtension{
		AlpnProtocols: supportedProtocolsALPN,
	}

	extMap[tls.ExtensionALPSOld] = &tls.ApplicationSettingsExtension{
		SupportedProtocols: supportedProtocolsALPS,
	}

	extMap[tls.ExtensionALPS] = &tls.ApplicationSettingsExtensionNew{
		SupportedProtocols: supportedProtocolsALPS,
	}

	if len(trustAnchors) > 0 {
		extMap[extensionTrustAnchors] = &tls.GenericExtension{Id: extensionTrustAnchors, Data: bytes.Clone(trustAnchors)}
	}

	extMap[tls.ExtensionRecordSizeLimit] = &tls.FakeRecordSizeLimitExtension{
		Limit: recordSizeLimit,
	}

	var exts []tls.TLSExtension
	for _, e := range extensions {
		eId, err := strconv.ParseUint(e, 10, 16)
		if err != nil {
			return tls.ClientHelloSpec{}, err
		}

		if uint16(eId) == tls.GREASE_PLACEHOLDER {
			// if we use multiple grease extensions with need to generate always a new value. therefore we are creating a new instance here
			exts = append(exts, &tls.UtlsGREASEExtension{})
			continue
		}

		te, ok := extMap[uint16(eId)]
		if !ok {
			if uint16(eId) == extensionTrustAnchors {
				return tls.ClientHelloSpec{}, fmt.Errorf("the ja3 string contains the trust_anchors extension (%d) but no trustAnchorsPayload was provided. Copy the data field of \"Unknown extension 51764\" from the browser fingerprint, or pass \"0000\" for an empty anchor list", extensionTrustAnchors)
			}

			return tls.ClientHelloSpec{}, fmt.Errorf("unknown extension with id %s provided", e)
		}
		exts = append(exts, te)
	}

	var suites []uint16
	for _, c := range ciphers {
		cid, err := strconv.ParseUint(c, 10, 16)
		if err != nil {
			return tls.ClientHelloSpec{}, err
		}
		suites = append(suites, uint16(cid))
	}

	return tls.ClientHelloSpec{
		CipherSuites:       suites,
		CompressionMethods: []byte{tls.CompressionNone},
		Extensions:         exts,
		GetSessionID:       sha256.Sum256,
	}, nil
}

func getExtensionBaseMap() map[uint16]tls.TLSExtension {
	return map[uint16]tls.TLSExtension{
		// This extension needs to be instantiated every time and not be reused if it occurs multiple times in the same ja3
		// tls.GREASE_PLACEHOLDER:     &tls.UtlsGREASEExtension{},

		tls.ExtensionServerName:    &tls.SNIExtension{},
		tls.ExtensionStatusRequest: &tls.StatusRequestExtension{},

		// These are applied later
		// tls.ExtensionSupportedCurves: &tls.SupportedCurvesExtension{...}
		// tls.ExtensionSupportedPoints: &tls.SupportedPointsExtension{...}
		// tls.ExtensionSignatureAlgorithms: &tls.SignatureAlgorithmsExtension{...}
		// tls.ExtensionCompressCertificate:  &tls.UtlsCompressCertExtension{...},
		// tls.ExtensionSupportedVersions: &tls.SupportedVersionsExtension{...}
		// tls.ExtensionKeyShare:     &tls.KeyShareExtension{...},
		// tls.ExtensionDelegatedCredentials: &tls.DelegatedCredentialsExtension{},
		// tls.ExtensionALPN: &tls.ALPNExtension{},
		// tls.ExtensionALPS:         &tls.ApplicationSettingsExtension{},
		// tls.ExtensionRecordSizeLimit:      &tls.FakeRecordSizeLimitExtension{},

		tls.ExtensionSCT:                  &tls.SCTExtension{},
		tls.ExtensionPadding:              &tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle},
		tls.ExtensionExtendedMasterSecret: &tls.ExtendedMasterSecretExtension{},
		tls.ExtensionSessionTicket:        &tls.SessionTicketExtension{},
		tls.ExtensionPreSharedKey:         &tls.UtlsPreSharedKeyExtension{},
		tls.ExtensionEarlyData:            &tls.GenericExtension{Id: tls.ExtensionEarlyData},
		tls.ExtensionCookie:               &tls.CookieExtension{},
		tls.ExtensionPSKModes: &tls.PSKKeyExchangeModesExtension{
			Modes: []uint8{
				tls.PskModeDHE,
			},
		},
		tls.ExtensionNextProtoNeg: &tls.NPNExtension{},
		tls.ExtensionRenegotiationInfo: &tls.RenegotiationInfoExtension{
			Renegotiation: tls.RenegotiateOnceAsClient,
		},
	}
}
