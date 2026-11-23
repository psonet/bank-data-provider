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
//! lp   jurisdiction
//! u32  n ‖ 32 upstream_pin*
//! lp   exchange_rate_endpoint                    (manifest schema 7, RFC-0018)
//! u32  n ‖ 32 exchange_rate_pin*
//! u32  n ‖ (lp source_key ‖ lp source_host)*
//! u32  max_deviation_bps
//! u8   reference_mode
//! u32  lookback_days
//! u64  fingerprint_genesis_secs                  (manifest schema 8, RFC-0020)
//! u32  fingerprint_day_secs
//! ```

use bdp_sync_prover::attestation::EnclaveType;
use bdp_sync_prover::manifest::{
    BuildProfile, ReferenceMode, RuntimeManifest, MANIFEST_SCHEMA_VERSION,
};
use bdp_sync_prover::wire::{push_len_prefixed as push_lp, push_u32, Reader, WireError};
use bdp_sync_prover::TeePlatform;

use crate::RaTlsError;

/// Version of the evidence encoding.
/// Bumped whenever the body changes (3: manifest schema 6, no `fs_committee`;
/// 4: manifest schema 7, the rate service and the reference policy;
/// 5: manifest schema 8, the fingerprint epoch calendar).
pub const EVIDENCE_VERSION: u8 = 5;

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
        push_lp(&mut out, m.jurisdiction.as_bytes());
        push_u32(&mut out, m.upstream_pins.len());
        for pin in &m.upstream_pins {
            out.extend_from_slice(pin);
        }
        push_lp(&mut out, m.exchange_rate_endpoint.as_bytes());
        push_u32(&mut out, m.exchange_rate_pins.len());
        for pin in &m.exchange_rate_pins {
            out.extend_from_slice(pin);
        }
        push_u32(&mut out, m.reference_sources.len());
        for (key, host) in &m.reference_sources {
            push_lp(&mut out, key.as_bytes());
            push_lp(&mut out, host.as_bytes());
        }
        out.extend_from_slice(&m.max_deviation_bps.to_le_bytes());
        out.push(m.reference_mode.as_byte());
        out.extend_from_slice(&m.lookback_days.to_le_bytes());
        out.extend_from_slice(&m.fingerprint_genesis_secs.to_le_bytes());
        out.extend_from_slice(&m.fingerprint_day_secs.to_le_bytes());
        out
    }

    /// Decode a certificate extension.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RaTlsError> {
        let mut r = Reader::new(bytes);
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
        let report = r.len_prefixed()?.to_vec();
        // Counts come off the wire from an unauthenticated peer: never
        // pre-allocate from them (RFC-0009 review).
        let n = r.u32()?;
        let mut cert_chain = Vec::new();
        for _ in 0..n {
            cert_chain.push(r.len_prefixed()?.to_vec());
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
                    v.push(r.len_prefixed()?.to_vec());
                }
                v
            },
            srs_digest: r.array::<32>()?,
            jurisdiction: r.string()?,
            upstream_pins: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(r.array::<32>()?);
                }
                v
            },
            exchange_rate_endpoint: r.string()?,
            exchange_rate_pins: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(r.array::<32>()?);
                }
                v
            },
            reference_sources: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push((r.string()?, r.string()?));
                }
                v
            },
            max_deviation_bps: u32::from_le_bytes(r.array::<4>()?),
            reference_mode: {
                let b = r.u8()?;
                ReferenceMode::from_byte(b)
                    .ok_or_else(|| RaTlsError::Evidence(format!("unknown reference mode {b}")))?
            },
            lookback_days: u32::from_le_bytes(r.array::<4>()?),
            fingerprint_genesis_secs: u64::from_le_bytes(r.array::<8>()?),
            fingerprint_day_secs: u32::from_le_bytes(r.array::<4>()?),
        };
        if !r.is_at_end() {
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

impl From<WireError> for RaTlsError {
    fn from(e: WireError) -> Self {
        Self::Evidence(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Evidence {
        Evidence {
            platform: TeePlatform::AmdSevSnp,
            enclave_type: EnclaveType {
                id: "bdp-tee-snp".into(),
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
                jurisdiction: String::new(),
                upstream_pins: Vec::new(),
                exchange_rate_endpoint: String::new(),
                exchange_rate_pins: Vec::new(),
                reference_sources: Vec::new(),
                max_deviation_bps: 500,
                reference_mode: ReferenceMode::Warn,
                lookback_days: 10,
                fingerprint_genesis_secs: 1_767_225_600,
                fingerprint_day_secs: 86_400,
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
        v[0] = 2; // the schema-5 body under the old version byte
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
