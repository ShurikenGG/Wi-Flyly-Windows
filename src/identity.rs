use crate::config::AppConfig;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::{Arc, RwLock};
use x509_parser::prelude::*;

#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
}

impl DeviceIdentity {
    pub fn load_or_generate() -> Result<Self, String> {
        let dir = AppConfig::data_dir();
        let cert_path = dir.join("device.cert.der");
        let key_path = dir.join("device.key.dpapi");

        if cert_path.exists() && key_path.exists() {
            if let (Ok(cert_bytes), Ok(enc_key)) = (fs::read(&cert_path), fs::read(&key_path)) {
                if let Ok(key_der) = dpapi_unprotect(&enc_key) {
                    let device_id = fingerprint_from_cert_der(&cert_bytes)?;
                    return Ok(Self {
                        device_id,
                        cert_der: CertificateDer::from(cert_bytes),
                        key_der,
                    });
                }
            }
        }

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("Keygen failed: {e}"))?;
        let mut params = CertificateParams::new(vec!["wiflyly.local".to_string()])
            .map_err(|e| format!("Cert params failed: {e}"))?;
        let mut dn = DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "Wi-Flyly Node");
        params.distinguished_name = dn;

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("Self-sign failed: {e}"))?;
        let cert_bytes = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        let enc_key = dpapi_protect(&key_der)?;
        fs::write(&cert_path, &cert_bytes).map_err(|e| e.to_string())?;
        fs::write(&key_path, &enc_key).map_err(|e| e.to_string())?;

        let device_id = fingerprint_from_cert_der(&cert_bytes)?;
        Ok(Self {
            device_id,
            cert_der: CertificateDer::from(cert_bytes),
            key_der,
        })
    }

    pub fn build_server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        let verifier = Arc::new(AnyClientCertVerifier);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let mut cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert_der.clone()], key)
            .map_err(|e| format!("TLS server config error: {e}"))?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    pub fn build_client_config(
        &self,
        expected_peer_id: Option<String>,
    ) -> Result<Arc<rustls::ClientConfig>, String> {
        let verifier = Arc::new(PinnedServerCertVerifier {
            expected_peer_id,
            observed_peer_id: Arc::new(RwLock::new(None)),
        });
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let mut cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.cert_der.clone()], key)
            .map_err(|e| format!("TLS client config error: {e}"))?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }
}

pub fn fingerprint_from_cert_der(cert_der: &[u8]) -> Result<String, String> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| format!("Invalid X509 DER certificate: {e}"))?;
    let spki_bytes = cert.public_key().raw;
    let hash = Sha256::digest(spki_bytes);
    Ok(URL_SAFE_NO_PAD.encode(hash))
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &input,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("CryptProtectData failed".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let vec = slice.to_vec();
    unsafe { LocalFree(output.pbData as _) };
    Ok(vec)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            0,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("CryptUnprotectData failed".to_string());
    }
    let slice = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let vec = slice.to_vec();
    unsafe { LocalFree(output.pbData as _) };
    Ok(vec)
}

#[cfg(not(windows))]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(data.to_vec())
}

#[derive(Debug)]
struct AnyClientCertVerifier;

impl ClientCertVerifier for AnyClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        fingerprint_from_cert_der(end_entity.as_ref())
            .map_err(|_| TlsError::General("Bad client SPKI".into()))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    expected_peer_id: Option<String>,
    observed_peer_id: Arc<RwLock<Option<String>>>,
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_id = fingerprint_from_cert_der(end_entity.as_ref())
            .map_err(|_| TlsError::General("Bad server SPKI".into()))?;

        if let Some(expected) = &self.expected_peer_id {
            if &actual_id != expected {
                return Err(TlsError::General("Peer key fingerprint mismatch".into()));
            }
        }
        *self.observed_peer_id.write().unwrap() = Some(actual_id);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
