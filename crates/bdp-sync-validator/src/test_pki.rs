//! A generated AMD-shaped PKI for tests (feature `test-util`).
//!
//! RSA-PSS ARK (self-signed) → RSA-PSS ASK → ECDSA-P384 VCEK — the
//! algorithms AMD uses — plus helpers that sign a synthetic SEV-SNP report
//! exactly as the firmware does. Verifiers that inject
//! [`TestPki::roots`] as their trusted set therefore run their real chain
//! logic against this PKI. Used by this crate's own tests and by crates
//! that verify SNP evidence off hardware (RA-TLS, RFC-0009).

use std::str::FromStr;
use std::sync::OnceLock;

use p384::ecdsa::signature::DigestSigner;
use rand_core::OsRng;
use rsa::pss::SigningKey as RsaPssSigningKey;
use rsa::sha2::{Digest, Sha384};
use rsa::signature::Keypair;
use rsa::signature::RandomizedSigner;
use rsa::RsaPrivateKey;
use sev::certs::snp::ecdsa::Signature as SnpSignature;
use sev::firmware::guest::{AttestationReport as SnpReport, GuestPolicy};
use sev::parser::ByteParser;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::der::asn1::OctetString;
use x509_cert::der::oid::{AssociatedOid, ObjectIdentifier};
use x509_cert::der::{Decode, Encode, EncodeValue, Length, Tag, Tagged, Writer};
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{DynSignatureAlgorithmIdentifier, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::Version;

use crate::snp::SnpRoots;

/// Number of bytes of the report covered by its signature.
const SIGNED_LEN: usize = 0x2a0;

/// The `hwID` this PKI's VCEK is issued for; the same chip id
/// [`unsigned_report`] puts in the report (RFC-0016).
pub const TEST_HW_ID: [u8; 64] = [0x11; 64];

/// The generated PKI, built once per process (RSA key generation is slow).
pub struct TestPki {
    vcek_key: p384::ecdsa::SigningKey,
    ark_key: RsaPssSigningKey<Sha384>,
    ask_key: RsaPssSigningKey<Sha384>,
    other_key: RsaPssSigningKey<Sha384>,
    /// DER, leaf first: VCEK, ASK, ARK.
    pub chain: Vec<Vec<u8>>,
    /// A second, unrelated self-signed root.
    pub other_ark: Vec<u8>,
}

impl TestPki {
    /// The process-wide instance.
    pub fn get() -> &'static TestPki {
        static PKI: OnceLock<TestPki> = OnceLock::new();
        PKI.get_or_init(Self::build)
    }

    /// A root set trusting exactly this PKI's ARK.
    pub fn roots(&self) -> SnpRoots {
        SnpRoots::from_der(std::slice::from_ref(&self.chain[2])).expect("test roots")
    }

    /// A root set trusting only the unrelated root.
    pub fn other_roots(&self) -> SnpRoots {
        SnpRoots::from_der(std::slice::from_ref(&self.other_ark)).expect("test roots")
    }

    /// This PKI's chain with a VCEK re-issued for `hw_id`, or without the
    /// `hwID` extension at all when it is `None` (as a VLEK certificate
    /// is). `raw` chooses AMD's own encoding — the 64 bytes as the
    /// extension value — over the DER `OCTET STRING` wrapping a mirror
    /// might use; a verifier accepts both (RFC-0016).
    pub fn chain_with_hw_id(&self, hw_id: Option<[u8; 64]>, raw: bool) -> Vec<Vec<u8>> {
        let extension = hw_id.map(|hw_id| {
            if raw {
                HwIdExtension::raw(hw_id)
            } else {
                HwIdExtension::wrapped(hw_id)
            }
        });
        self.chain_with_hw_id_extensions(&extension.into_iter().collect::<Vec<_>>())
    }

    /// This PKI's chain with a VCEK carrying one `hwID` extension per entry
    /// in `values`, each holding exactly those bytes as its extension
    /// value: the malformed encodings and the duplicated extension a
    /// verifier must refuse (RFC-0016). Well-formed ids go through
    /// [`TestPki::chain_with_hw_id`].
    pub fn chain_with_hw_id_bytes(&self, values: &[&[u8]]) -> Vec<Vec<u8>> {
        let extensions: Vec<HwIdExtension> =
            values.iter().map(|v| HwIdExtension::bytes(v)).collect();
        self.chain_with_hw_id_extensions(&extensions)
    }

    fn chain_with_hw_id_extensions(&self, extensions: &[HwIdExtension]) -> Vec<Vec<u8>> {
        let vcek = vcek_cert(&self.ask_key, self.vcek_key.verifying_key(), extensions);
        vec![vcek, self.chain[1].clone(), self.chain[2].clone()]
    }

    /// A CRL issued by this PKI's ARK revoking `serials` (RFC-0016 tests).
    pub fn crl(&self, serials: &[u32]) -> Vec<u8> {
        crl_signed_by(&self.ark_key, &self.chain[2], serials, Vec::new())
    }

    /// A CRL by this PKI's ARK carrying a **critical** issuing
    /// distribution point: a partitioned list, which RFC 5280 §5.2 says a
    /// verifier that does not implement the extension must reject.
    pub fn crl_with_critical_extension(&self, serials: &[u32]) -> Vec<u8> {
        crl_signed_by(
            &self.ark_key,
            &self.chain[2],
            serials,
            vec![Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.28"),
                critical: true,
                // An empty DistributionPoint: the content is never read.
                extn_value: OctetString::new(vec![0x30, 0x00]).expect("octets"),
            }],
        )
    }

    /// A CRL by this PKI's ARK carrying the non-critical extensions a real
    /// list has (here: a CRL number), which must not be refused.
    pub fn crl_with_crl_number(&self, serials: &[u32]) -> Vec<u8> {
        crl_signed_by(
            &self.ark_key,
            &self.chain[2],
            serials,
            vec![Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.20"),
                critical: false,
                // INTEGER 1.
                extn_value: OctetString::new(vec![0x02, 0x01, 0x01]).expect("octets"),
            }],
        )
    }

    /// A CRL by the unrelated root, revoking `serials`.
    pub fn crl_by_other_root(&self, serials: &[u32]) -> Vec<u8> {
        crl_signed_by(&self.other_key, &self.other_ark, serials, Vec::new())
    }

    /// A CRL that names this PKI's ARK as issuer but is signed by the
    /// unrelated root's key: a forgery a verifier must refuse.
    pub fn forged_crl(&self, serials: &[u32]) -> Vec<u8> {
        crl_signed_by(&self.other_key, &self.chain[2], serials, Vec::new())
    }

    /// Sign `report` with the fake VCEK as the firmware would: ECDSA-P384
    /// over SHA-384 of the first 0x2a0 bytes, `r`/`s` little-endian in 72
    /// bytes. Returns the complete report bytes.
    pub fn sign_report(&self, mut report: SnpReport) -> Vec<u8> {
        let raw = report.to_bytes().expect("encode").to_vec();
        let digest = Sha384::new_with_prefix(&raw[..SIGNED_LEN]);
        let sig: p384::ecdsa::Signature = self.vcek_key.sign_digest(digest);
        let le72 = |be: &[u8]| {
            let mut out = [0u8; 72];
            for (i, b) in be.iter().rev().enumerate() {
                out[i] = *b;
            }
            out
        };
        report.signature = SnpSignature::new(le72(&sig.r().to_bytes()), le72(&sig.s().to_bytes()));
        report.to_bytes().expect("encode signed").to_vec()
    }

    fn build() -> Self {
        let ark_key = rsa_key();
        let ask_key = rsa_key();
        let vcek_key = p384::ecdsa::SigningKey::random(&mut OsRng);

        let ark = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity(),
            name("CN=TEST-ARK,O=BDP Test PKI"),
            SubjectPublicKeyInfoOwned::from_key(ark_key.verifying_key()).expect("spki"),
            &ark_key,
        )
        .expect("ark builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("ark");

        let ask = CertificateBuilder::new(
            Profile::SubCA {
                issuer: name("CN=TEST-ARK,O=BDP Test PKI"),
                path_len_constraint: Some(0),
            },
            SerialNumber::from(2u32),
            validity(),
            name("CN=TEST-ASK,O=BDP Test PKI"),
            SubjectPublicKeyInfoOwned::from_key(ask_key.verifying_key()).expect("spki"),
            &ark_key,
        )
        .expect("ask builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("ask");

        // As AMD issues it: the chip id in the `hwID` extension.
        let vcek = vcek_cert(
            &ask_key,
            vcek_key.verifying_key(),
            &[HwIdExtension::raw(TEST_HW_ID)],
        );

        let other_key = rsa_key();
        let other_ark = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(9u32),
            validity(),
            name("CN=OTHER-ARK,O=Someone Else"),
            SubjectPublicKeyInfoOwned::from_key(other_key.verifying_key()).expect("spki"),
            &other_key,
        )
        .expect("other builder")
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("other ark");

        Self {
            vcek_key,
            ark_key,
            ask_key,
            other_key,
            chain: vec![vcek, ask.to_der().expect("der"), ark.to_der().expect("der")],
            other_ark: other_ark.to_der().expect("der"),
        }
    }
}

/// An unsigned synthetic Milan-shaped report (version 2, non-Turin chip id)
/// with the given binding, measurement, debug bit and SNP firmware SVN.
pub fn unsigned_report(
    report_data: [u8; 64],
    measurement: [u8; 48],
    debug: bool,
    snp_svn: u8,
) -> SnpReport {
    let mut report = SnpReport {
        version: 2,
        ..SnpReport::default()
    };
    report.sig_algo = 1;
    report.report_data = report_data;
    report.measurement = measurement;
    report.chip_id = TEST_HW_ID;
    report.reported_tcb.bootloader = 3;
    report.reported_tcb.snp = snp_svn;
    report.reported_tcb.microcode = 209;
    let mut policy = GuestPolicy::default();
    policy.set_abi_minor(31);
    policy.set_debug_allowed(debug);
    policy.set_smt_allowed(true);
    report.policy = policy;
    report
}

/// AMD's `hwID` extension of a VCEK certificate: the chip the key was
/// issued for. The bytes go into the extension value verbatim, so a test
/// can hand over any encoding it likes.
struct HwIdExtension {
    value: Vec<u8>,
}

impl HwIdExtension {
    /// AMD's own encoding: the 64 bytes as the extension value.
    fn raw(hw_id: [u8; 64]) -> Self {
        Self {
            value: hw_id.to_vec(),
        }
    }

    /// The DER `OCTET STRING` wrapping a re-issuing mirror may use.
    fn wrapped(hw_id: [u8; 64]) -> Self {
        Self {
            value: OctetString::new(hw_id.to_vec())
                .expect("octets")
                .to_der()
                .expect("der"),
        }
    }

    /// An arbitrary extension value, for the encodings a verifier refuses.
    fn bytes(value: &[u8]) -> Self {
        Self {
            value: value.to_vec(),
        }
    }
}

impl AssociatedOid for HwIdExtension {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.4");
}

impl Tagged for HwIdExtension {
    fn tag(&self) -> Tag {
        Tag::OctetString
    }
}

impl EncodeValue for HwIdExtension {
    fn value_len(&self) -> x509_cert::der::Result<Length> {
        Length::try_from(self.value.len())
    }

    fn encode_value(&self, writer: &mut impl Writer) -> x509_cert::der::Result<()> {
        writer.write(&self.value)
    }
}

impl AsExtension for HwIdExtension {
    fn critical(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        false
    }

    fn to_extension(
        &self,
        _subject: &Name,
        _extensions: &[Extension],
    ) -> Result<Extension, x509_cert::der::Error> {
        // The value as the caller gave it: the default `to_extension` would
        // wrap it in a second OCTET STRING.
        Ok(Extension {
            extn_id: Self::OID,
            critical: false,
            extn_value: OctetString::new(self.value.clone())?,
        })
    }
}

/// A VCEK certificate for `vcek_public` signed by the ASK, carrying one
/// `hwID` extension per entry of `hw_ids`. DER.
fn vcek_cert(
    ask_key: &RsaPssSigningKey<Sha384>,
    vcek_public: &p384::ecdsa::VerifyingKey,
    hw_ids: &[HwIdExtension],
) -> Vec<u8> {
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: name("CN=TEST-ASK,O=BDP Test PKI"),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(3u32),
        validity(),
        name("CN=TEST-VCEK,O=BDP Test PKI"),
        SubjectPublicKeyInfoOwned::from_key(*vcek_public).expect("spki"),
        ask_key,
    )
    .expect("vcek builder");
    for hw_id in hw_ids {
        builder.add_extension(hw_id).expect("hwID extension");
    }
    builder
        .build_with_rng::<rsa::pss::Signature>(&mut OsRng)
        .expect("vcek")
        .to_der()
        .expect("der")
}

/// A version-3 report (CPUID fields present, Milan) whose `CHIP_ID` is all
/// zero: what the firmware writes when the host set `MASK_CHIP_ID`.
///
/// A version-2 report cannot express this — the firmware identifies the
/// CPU generation from the chip id there, so the `sev` codec refuses an
/// all-zero one and such a report never parses.
pub fn masked_chip_id_report(report_data: [u8; 64], measurement: [u8; 48]) -> SnpReport {
    let mut report = unsigned_report(report_data, measurement, false, 21);
    report.version = 3;
    report.cpuid_fam_id = Some(0x19);
    report.cpuid_mod_id = Some(0x01);
    report.cpuid_step = Some(0x00);
    report.chip_id = [0u8; 64];
    report
}

fn name(s: &str) -> Name {
    Name::from_str(s).expect("name")
}

fn validity() -> Validity {
    Validity::from_now(std::time::Duration::from_secs(3600)).expect("validity")
}

fn rsa_key() -> RsaPssSigningKey<Sha384> {
    // 2048 bits keeps tests fast; AMD uses 4096 but the verifier is agnostic.
    RsaPssSigningKey::<Sha384>::new(RsaPrivateKey::new(&mut OsRng, 2048).expect("rsa key"))
}

/// A CRL over `serials`, naming `issuer_der`'s subject as issuer and signed by `key`.
fn crl_signed_by(
    key: &RsaPssSigningKey<Sha384>,
    issuer_der: &[u8],
    serials: &[u32],
    extensions: Vec<Extension>,
) -> Vec<u8> {
    let issuer = x509_cert::Certificate::from_der(issuer_der).expect("issuer");
    let alg = key.signature_algorithm_identifier().expect("alg");
    let now = std::time::SystemTime::now();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: alg.clone(),
        issuer: issuer.tbs_certificate.subject,
        this_update: Time::try_from(now).expect("time"),
        next_update: Some(
            Time::try_from(now + std::time::Duration::from_secs(30 * 86_400)).expect("time"),
        ),
        revoked_certificates: Some(
            serials
                .iter()
                .map(|s| RevokedCert {
                    serial_number: SerialNumber::from(*s),
                    revocation_date: Time::try_from(now).expect("time"),
                    crl_entry_extensions: None,
                })
                .collect(),
        ),
        crl_extensions: if extensions.is_empty() {
            None
        } else {
            Some(extensions)
        },
    };
    let tbs_der = tbs.to_der().expect("tbs der");
    let signature: rsa::pss::Signature = key.sign_with_rng(&mut OsRng, &tbs_der);
    let sig_bytes: Box<[u8]> = signature.into();
    let list = CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg,
        signature: x509_cert::der::asn1::BitString::from_bytes(&sig_bytes).expect("bits"),
    };
    list.to_der().expect("crl der")
}
