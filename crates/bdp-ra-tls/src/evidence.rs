//! The evidence extension: what a certificate says about the enclave behind
//! it, and its byte encoding.
//!
//! ```text
//! u8   version = 1
//! u8   platform            (TeePlatform discriminant)
//! lp   enclave_type_id     lp = u32le(len) ‖ bytes
//! lp   enclave_type_version
//! lp   report              native document (SNP ATTESTATION_REPORT / Local COSE_Sign1)
//! u32  n ‖ lp cert*        DER, leaf first (empty for Local)
//! u16  manifest schema version
//! lp   provider, lp build_profile, lp effective_base_url,
//! lp   provider_environment, lp bank_identifier_scheme, lp credential_id
//! u8   sealing_key_is_zero
//! u32  n ‖ lp peer_measurement*
//! 32   srs_digest
//! 32   fs_committee
//! lp   jurisdiction
//! u32  n ‖ 32 upstream_pin*
//! ```

use bdp_sync_prover::attestation::EnclaveType;
use bdp_sync_prover::manifest::{BuildProfile, RuntimeManifest, MANIFEST_SCHEMA_VERSION};
use bdp_sync_prover::TeePlatform;

use crate::RaTlsError;

/// Version of the evidence encoding.
/// Bumped whenever the body changes (2: manifest schema 5 fields).
pub const EVIDENCE_VERSION: u8 = 2;

/// Attestation evidence carried in a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Platform that produced `report`.
    pub platform: TeePlatform,
    /// Software identity of the enclave.
    pub enclave_type: EnclaveType,
    /// The native attestation document whose `report_data` is the RA-TLS
    /// binding.
    pub report: Vec<u8>,
    /// Certificates rooting `report` to the vendor, DER, leaf first.
    pub cert_chain: Vec<Vec<u8>>,
    /// The runtime manifest the enclave booted with.
    pub manifest: RuntimeManifest,
}

impl Evidence {
    /// Encode for the certificate extension.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2048);
        out.push(EVIDENCE_VERSION);
        out.push(self.platform as u8);
        push_lp(&mut out, self.enclave_type.id.as_bytes());
        push_lp(&mut out, self.enclave_type.version.as_bytes());
        push_lp(&mut out, &self.report);
        push_u32(&mut out, self.cert_chain.len());
        for c in &self.cert_chain {
            push_lp(&mut out, c);
        }
        let m = &self.manifest;
        out.extend_from_slice(&MANIFEST_SCHEMA_VERSION.to_le_bytes());
        for f in [
            m.provider.as_str(),
            m.build_profile.as_str(),
            m.effective_base_url.as_str(),
            m.provider_environment.as_str(),
            m.bank_identifier_scheme.as_str(),
            m.credential_id.as_str(),
        ] {
            push_lp(&mut out, f.as_bytes());
        }
        out.push(u8::from(m.sealing_key_is_zero));
        push_u32(&mut out, m.peer_measurements.len());
        for pm in &m.peer_measurements {
            push_lp(&mut out, pm);
        }
        out.extend_from_slice(&m.srs_digest);
        out.extend_from_slice(&m.fs_committee);
        push_lp(&mut out, m.jurisdiction.as_bytes());
        push_u32(&mut out, m.upstream_pins.len());
        for pin in &m.upstream_pins {
            out.extend_from_slice(pin);
        }
        out
    }

    /// Decode a certificate extension.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RaTlsError> {
        let mut r = Reader { bytes, pos: 0 };
        let version = r.u8()?;
        if version != EVIDENCE_VERSION {
            return Err(RaTlsError::Evidence(format!(
                "unsupported evidence version {version}"
            )));
        }
        let platform = match r.u8()? {
            1 => TeePlatform::AwsNitro,
            2 => TeePlatform::IntelTdx,
            3 => TeePlatform::IntelSgx,
            4 => TeePlatform::AmdSevSnp,
            255 => TeePlatform::Local,
            other => return Err(RaTlsError::Evidence(format!("unknown platform {other}"))),
        };
        let enclave_type = EnclaveType {
            id: r.string()?,
            version: r.string()?,
        };
        let report = r.lp()?.to_vec();
        // Counts come off the wire from an unauthenticated peer: never
        // pre-allocate from them (RFC-0009 review).
        let n = r.u32()?;
        let mut cert_chain = Vec::new();
        for _ in 0..n {
            cert_chain.push(r.lp()?.to_vec());
        }
        let schema = u16::from_le_bytes(r.array::<2>()?);
        if schema != MANIFEST_SCHEMA_VERSION {
            return Err(RaTlsError::Evidence(format!(
                "unsupported manifest schema {schema}"
            )));
        }
        let provider = r.string()?;
        let build_profile = r.string()?;
        let build_profile = BuildProfile::parse(&build_profile).ok_or_else(|| {
            RaTlsError::Evidence(format!("unknown build profile {build_profile}"))
        })?;
        let manifest = RuntimeManifest {
            provider,
            build_profile,
            effective_base_url: r.string()?,
            provider_environment: r.string()?,
            bank_identifier_scheme: r.string()?,
            credential_id: r.string()?,
            sealing_key_is_zero: r.u8()? != 0,
            peer_measurements: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(r.lp()?.to_vec());
                }
                v
            },
            srs_digest: r.array::<32>()?,
            fs_committee: r.array::<32>()?,
            jurisdiction: r.string()?,
            upstream_pins: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(r.array::<32>()?);
                }
                v
            },
        };
        if r.pos != bytes.len() {
            return Err(RaTlsError::Evidence("trailing bytes".into()));
        }
        Ok(Self {
            platform,
            enclave_type,
            report,
            cert_chain,
            manifest,
        })
    }
}

fn push_u32(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("evidence field exceeds u32");
    out.extend_from_slice(&n.to_le_bytes());
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], RaTlsError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| RaTlsError::Evidence("truncated".into()))?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, RaTlsError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<usize, RaTlsError> {
        let b = self.array::<4>()?;
        usize::try_from(u32::from_le_bytes(b)).map_err(|_| RaTlsError::Evidence("count".into()))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], RaTlsError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    fn lp(&mut self) -> Result<&[u8], RaTlsError> {
        let len = self.u32()?;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, RaTlsError> {
        String::from_utf8(self.lp()?.to_vec())
            .map_err(|e| RaTlsError::Evidence(format!("utf-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Evidence {
        Evidence {
            platform: TeePlatform::AmdSevSnp,
            enclave_type: EnclaveType {
                id: "bdp-sync-prover-snp".into(),
                version: "0.1.0".into(),
            },
            report: vec![0xAB; 1184],
            cert_chain: vec![vec![1, 2], vec![3], vec![]],
            manifest: RuntimeManifest {
                provider: "teller".into(),
                build_profile: BuildProfile::Release,
                effective_base_url: "https://api.teller.io".into(),
                provider_environment: "production".into(),
                bank_identifier_scheme: "aba".into(),
                credential_id: "app".into(),
                sealing_key_is_zero: false,
                peer_measurements: vec![vec![0x8C; 48]],
                srs_digest: [0u8; 32],
                fs_committee: [0u8; 32],
                jurisdiction: String::new(),
                upstream_pins: Vec::new(),
            },
        }
    }

    #[test]
    fn test_round_trip_and_rejections() {
        let e = sample();
        let bytes = e.to_bytes();
        assert_eq!(Evidence::from_bytes(&bytes).expect("decode"), e);

        let mut v = bytes.clone();
        v[0] = EVIDENCE_VERSION + 1;
        assert!(Evidence::from_bytes(&v).is_err());
        v[0] = 1; // the schema-4 body under the old version byte
        assert!(Evidence::from_bytes(&v).is_err());
        let mut p = bytes.clone();
        p[1] = 7;
        assert!(Evidence::from_bytes(&p).is_err());
        assert!(Evidence::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut t = bytes.clone();
        t.push(0);
        assert!(Evidence::from_bytes(&t).is_err());
    }
}
