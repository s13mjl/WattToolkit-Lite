//! Certificate management, mirroring the original CertificateManager.
//!
//! Generates a self-signed root CA and per-SNI leaf certificates for the
//! MITM reverse proxy (Hosts mode). Both use RSA-2048/SHA-256, like the
//! original's `CertGenerator` (rcgen's aws-lc-rs backend generates the keys).
//! The root cert is stored in the app data directory;
//! install/remove use certutil / PowerShell against the LocalMachine Root
//! store (requires elevation, like the original). Whether the system trusts
//! the certificate is answered in-process from the certificate stores.

use crate::paths;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    PKCS_RSA_SHA256,
};
use rustls::pki_types::CertificateDer;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use windows_sys::Win32::Security::Cryptography as crypt;

/// Root certificate name: the original hard-codes `CertificateConstants.RootCertificateName`
/// as `"SteamTools Certificate"` with the note 硬编码不可改动，确保兼容性 - its own
/// removal searches the store by that subject name, so a different name would leave
/// the entry behind (and a user alternating between the two builds would end up with
/// two roots). The key material is still this program's own, and trust is detected
/// by the certificate itself, not by the name.
pub const ROOT_CERT_NAME: &str = "SteamTools Certificate";

/// Root certificate validity in days (mirrors original CertificateConstants).
pub const CERT_VALID_DAYS: i64 = 300;

/// Serialises generation like the original's `lockGenerateCertificate`: the CER
/// and key files are two files here, so two interleaved generates could leave a
/// pair that does not match.
static GENERATE_LOCK: Mutex<()> = Mutex::new(());

fn cer_path() -> std::path::PathBuf {
    paths::cert_dir().join("root.cer")
}

fn key_path() -> std::path::PathBuf {
    paths::cert_dir().join("root.key.der")
}

pub struct RootCertificate {
    pub der: Vec<u8>,
    pub key_pkcs8: Vec<u8>,
    /// The CA's own validity window. Leaves copy both ends (`CreateEndCertificate`
    /// clamps them to the issuer's), so a long-lived CA keeps old leaves valid.
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

/// The root CA's parameters - the original's `CertGenerator.CreateCACertificate`
/// plus the validity window `CertificateManagerImpl` passes it: subject
/// `C=CN, O=BeyondDimension, OU=Technical Department, CN={name}` with the same SAN,
/// `CA=true, pathLenConstraint=1`, `DigitalSignature|CrlSign|KeyCertSign` and the
/// server+client EKUs. The key is RSA-2048/SHA-256, exactly the original's
/// `CertGenerator.CreateCACertificate`.
fn root_params() -> CertificateParams {
    let mut params = CertificateParams::new(vec![ROOT_CERT_NAME.to_string()])
        .expect("the root SAN name is a valid DNS name");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "CN");
    dn.push(DnType::OrganizationName, "BeyondDimension");
    dn.push(DnType::OrganizationalUnitName, "Technical Department");
    dn.push(DnType::CommonName, ROOT_CERT_NAME);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    // `CertificateManagerImpl` anchors both ends on the local date:
    // `DateTime.Today.AddDays(-1)` and `DateTime.Today.AddDays(CertificateValidDays)`.
    // `DateTime.Today` is local midnight, so the window does not drift with the
    // time of day the certificate happens to be generated at.
    let anchor = local_midnight_utc();
    params.not_before = anchor - time::Duration::days(1);
    params.not_after = anchor + time::Duration::days(CERT_VALID_DAYS);
    params
}

/// The current local date's midnight as an `OffsetDateTime` (UTC instant).
///
/// `DateTime.Today` is a Kind=Local value at 00:00; handing it to
/// `DateTimeOffset` takes the instant that local midnight denotes. A zone
/// whose midnight does not exist (a DST jump) or is ambiguous resolves to the
/// first valid instant, which is as close as the upstream local-time value
/// gets.
fn local_midnight_utc() -> OffsetDateTime {
    use chrono::{Local, TimeZone};
    let now = Local::now();
    let Some(midnight) = now.date_naive().and_hms_opt(0, 0, 0) else {
        return OffsetDateTime::now_utc();
    };
    let seconds = match Local.from_local_datetime(&midnight) {
        chrono::LocalResult::Single(dt) => dt.timestamp(),
        chrono::LocalResult::Ambiguous(first, _) => first.timestamp(),
        chrono::LocalResult::None => now.timestamp(),
    };
    OffsetDateTime::from_unix_timestamp(seconds).unwrap_or_else(|_| OffsetDateTime::now_utc())
}

/// A root certificate built in memory with the same parameters as `generate`, for
/// tests that need a CA without touching the user's app data.
#[cfg(test)]
pub fn test_root() -> Arc<RootCertificate> {
    let key = KeyPair::generate_for(&PKCS_RSA_SHA256).expect("test key");
    let cert = root_params().self_signed(&key).expect("test root");
    Arc::new(RootCertificate {
        der: cert.der().to_vec(),
        key_pkcs8: key.serialize_der(),
        not_before: SystemTime::now() - Duration::from_secs(3600),
        not_after: SystemTime::now() + Duration::from_secs(3600),
    })
}

impl RootCertificate {
    fn valid(&self) -> bool {
        SystemTime::now() < self.not_after
    }
}

/// The certificate manager, mirroring CertificateManagerImpl.
#[derive(Clone)]
pub struct CertificateManager {
    inner: Arc<Mutex<Option<Arc<RootCertificate>>>>,
    /// Cached trust-store verdict: 0 = not probed, 1 = trusted, 2 = not
    /// trusted. `install`/`remove` update it so a start can rely on the answer
    /// it just created (the original re-checks after installing).
    trusted: Arc<AtomicU8>,
}

impl CertificateManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            trusted: Arc::new(AtomicU8::new(0)),
        }
    }

    /// A manager backed by explicit root material, for tests: nothing is read from
    /// or written to the certificate files this program installs for real.
    #[cfg(test)]
    pub fn with_root(root: Arc<RootCertificate>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(root))),
            trusted: Arc::new(AtomicU8::new(0)),
        }
    }

    /// Load (or lazily keep absent) the root certificate.
    pub fn load(&self) -> Option<Arc<RootCertificate>> {
        {
            let g = self.inner.lock().ok()?;
            if let Some(rc) = g.as_ref() {
                if rc.valid() {
                    return Some(rc.clone());
                }
            }
        }
        if cer_path().exists() && key_path().exists() {
            let cer = std::fs::read(cer_path()).ok()?;
            let key = std::fs::read(key_path()).ok()?;
            if let Ok((_, parsed)) = x509_parser::parse_x509_certificate(&cer) {
                // Two files, one pair: `load` must not hand out a certificate
                // whose key file belongs to another generation (the original's
                // single PFX cannot be split like this).
                let pair_ok = KeyPair::try_from(key.as_slice())
                    .map(|pair| {
                        pair.public_key_raw()
                            == parsed.public_key().subject_public_key.data.as_ref()
                    })
                    .unwrap_or(false);
                if !pair_ok {
                    log::warn!(
                        target: "wtlite_core::cert",
                        "根证书文件与私钥不匹配，将重新生成"
                    );
                    return None;
                }
                let dt_after = parsed.tbs_certificate.validity.not_after.to_datetime();
                let not_after = SystemTime::UNIX_EPOCH
                    + Duration::from_secs(dt_after.unix_timestamp().max(0) as u64);
                let dt_before = parsed.tbs_certificate.validity.not_before.to_datetime();
                let not_before = SystemTime::UNIX_EPOCH
                    + Duration::from_secs(dt_before.unix_timestamp().max(0) as u64);
                let rc = RootCertificate {
                    der: cer,
                    key_pkcs8: key,
                    not_before,
                    not_after,
                };
                if rc.valid() {
                    let out = Arc::new(rc);
                    if let Ok(mut g) = self.inner.lock() {
                        *g = Some(out.clone());
                    }
                    return Some(out);
                }
            }
        }
        None
    }

    /// Generate the root certificate (mirrors GenerateCertificate).
    pub fn generate(&self) -> Result<Arc<RootCertificate>, String> {
        let _guard = GENERATE_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(|e| e.to_string())?;
        let params = root_params();
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;

        let not_after_sys =
            SystemTime::now() + Duration::from_secs((CERT_VALID_DAYS as u64) * 86400);
        let rc = RootCertificate {
            der: cert.der().to_vec(),
            key_pkcs8: key.serialize_der(),
            not_before: SystemTime::now() - Duration::from_secs(86400),
            not_after: not_after_sys,
        };
        std::fs::write(cer_path(), &rc.der).map_err(|e| e.to_string())?;
        std::fs::write(key_path(), &rc.key_pkcs8).map_err(|e| e.to_string())?;
        let out = Arc::new(rc);
        if let Ok(mut g) = self.inner.lock() {
            *g = Some(out.clone());
        }
        // A fresh certificate is not in any store yet; the next `is_installed`
        // must probe again instead of trusting the previous root's verdict.
        self.trusted.store(0, Ordering::Relaxed);
        Ok(out)
    }

    /// Get-or-create the root certificate.
    pub fn root(&self) -> Result<Arc<RootCertificate>, String> {
        if let Some(rc) = self.load() {
            return Ok(rc);
        }
        self.generate()
    }

    /// Generate a leaf (server) certificate for the given SNI, signed by the root.
    /// Returns (cert_der, leaf_key_pkcs8_der, not_after).
    pub fn leaf_for(
        &self,
        sni: &str,
        rc: &Arc<RootCertificate>,
    ) -> Result<(Vec<u8>, Vec<u8>, SystemTime), String> {
        // The stored root may predate the switch to RSA (an ECDSA key from an
        // older build); `TryFrom` detects the algorithm from the PKCS#8 key.
        let root_key = KeyPair::try_from(rc.key_pkcs8.as_slice()).map_err(|e| e.to_string())?;
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(rc.der.clone()), root_key)
            .map_err(|e| e.to_string())?;

        let leaf_key = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(|e| e.to_string())?;
        // The original leaf SAN is domain + MachineName + both loopback IPs; the
        // loopback entries matter when a client connects to 127.0.0.1 / ::1
        // directly (Hosts mode) and validates the name against the address.
        //
        // A ClientHello without SNI reaches here as an empty `sni`
        // (`GetOrCreateServerCert(ctx.ClientHelloInfo.ServerName)` with a null
        // name): the original's subject is `CN=` and its `Add("")` throws, so the
        // leaf carries no domain SAN at all - only the machine name and the two
        // loopback addresses.
        let mut dns_names = Vec::new();
        if !sni.is_empty() {
            dns_names.push(sni.to_string());
        }
        if let Ok(machine) = std::env::var("COMPUTERNAME") {
            let machine = machine.trim();
            // `CertGenerator.Add` catches the IDN failure of an unusable machine
            // name and keeps the certificate; rcgen would fail the whole leaf,
            // so validate each optional name the same way it will be encoded.
            if !machine.is_empty() && CertificateParams::new(vec![machine.to_string()]).is_ok() {
                dns_names.push(machine.to_string());
            }
        }
        let mut params = CertificateParams::new(dns_names).map_err(|e| e.to_string())?;
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::from([
                127, 0, 0, 1,
            ])));
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V6(
                std::net::Ipv6Addr::LOCALHOST,
            )));
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, sni);
        params.distinguished_name = dn;
        // `CreateEndCertificate` writes an explicit, critical
        // `BasicConstraints(CA=false)`; rcgen's default omits the extension.
        params.is_ca = IsCa::ExplicitNoCa;
        // `CreateEndCertificate`: a null `notBefore` becomes the **issuer's**
        // NotBefore (the leaf is valid from the CA's own start), and null
        // `notAfter` becomes its NotAfter - so both ends copy the CA.
        params.not_before = OffsetDateTime::from(rc.not_before);
        // Original: one year clamped to the CA, whose own validity is 300 days.
        // Browsers otherwise reject a cached leaf after 30 days until restart.
        let leaf_not_after_sys = std::cmp::min(
            SystemTime::now() + Duration::from_secs(365 * 86400),
            rc.not_after,
        );
        params.not_after = OffsetDateTime::from(leaf_not_after_sys);
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        // The original's leaf carries an Authority Key Identifier built from the
        // CA's Subject Key Identifier (`CreateEndCertificate`).
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| e.to_string())?;
        Ok((
            cert.der().to_vec(),
            leaf_key.serialize_der(),
            leaf_not_after_sys,
        ))
    }

    /// Install the root certificate into the LocalMachine Root store (needs admin).
    pub fn install(&self) -> Result<String, String> {
        let root = self.root()?;
        // `GenerateCertificateUnlock` re-saves the CER on every check, so an
        // install still works when only the cached root is left.
        if !cer_path().exists() {
            std::fs::write(cer_path(), &root.der).map_err(|e| e.to_string())?;
        }
        let cer = cer_path();
        let out = std::process::Command::new("certutil")
            .args(["-addstore", "Root"])
            .arg(cer.as_os_str())
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            // `SetupRootCertificate` re-probes the store after the install and
            // returns that verdict; the command's exit code alone is not proof.
            self.reset_trust();
            if self.is_installed() {
                Ok("installed".to_string())
            } else {
                Err("安装后未在证书存储中找到根证书".to_string())
            }
        } else {
            Err(format!(
                "certutil failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    }

    /// Remove our root certificate from the LocalMachine Root store (needs admin).
    /// `DeleteRootCertificate`: with no root loaded the original returns true
    /// without touching the store or the files; otherwise only when the store
    /// really no longer holds the certificate are the in-memory root and both
    /// files dropped, so the next setup generates a fresh key - a certificate
    /// still present is a failure.
    pub fn remove(&self) -> Result<String, String> {
        let Some(rc) = self.load() else {
            self.trusted.store(2, Ordering::Relaxed);
            return Ok("removed".to_string());
        };
        let ps = format!(
            r"Get-ChildItem Cert:\LocalMachine\Root | Where-Object {{ $_.Subject -like 'CN=*{name}*' }} | ForEach-Object {{ Remove-Item $_.PSPath -Force }}",
            name = ROOT_CERT_NAME
        );
        // `SharedRemoveTrustedRootCertificate` swallows removal failures (it
        // logs and continues); the store probe below decides.
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output();
        if SystemTime::now() < rc.not_after && store_has_cert(&rc.der) {
            self.trusted.store(1, Ordering::Relaxed);
            return Err("certificate is still installed".to_string());
        }
        if let Ok(mut g) = self.inner.lock() {
            *g = None;
        }
        let _ = std::fs::remove_file(cer_path());
        let _ = std::fs::remove_file(key_path());
        self.trusted.store(2, Ordering::Relaxed);
        Ok("removed".to_string())
    }

    /// Whether the system trusts **our** root certificate, i.e. whether the leaf
    /// certificates the MITM hands to clients would validate.
    ///
    /// This is a trust-store question, not a file question: the CA file may exist
    /// while a *different* certificate (or none at all) is installed, in which
    /// case every locally terminated TLS connection would fail with a certificate
    /// error. The stores are queried in-process through crypt32 (no
    /// `certutil`/PowerShell round trip) and the certificate is compared byte for
    /// byte, so a stale certificate with the same subject name does not count.
    ///
    /// Windows puts a certificate installed by the app (`certutil -addstore Root`,
    /// i.e. without `-user`) into the *machine* store; that is the store the
    /// original checks (`X509Store(StoreName.Root, StoreLocation.LocalMachine)`),
    /// and a user-store copy alone does not count. Expired certificates are not
    /// installed either (`NotAfter <= DateTime.Now -> false`).
    /// The verdict is cached between calls but `ProxyManager::start` clears it
    /// first: the original's `CheckRootCertificate` re-reads the store on every
    /// start, so a certificate installed or removed while this program is
    /// running is picked up by the next start, not only by a process restart.
    pub fn is_installed(&self) -> bool {
        const TRUSTED: u8 = 1;
        const UNTRUSTED: u8 = 2;
        match self.trusted.load(Ordering::Relaxed) {
            TRUSTED => true,
            UNTRUSTED => false,
            _ => {
                let installed = match self.load() {
                    Some(rc) => SystemTime::now() < rc.not_after && store_has_cert(&rc.der),
                    None => false,
                };
                self.trusted.store(
                    if installed { TRUSTED } else { UNTRUSTED },
                    Ordering::Relaxed,
                );
                installed
            }
        }
    }

    /// Forget the cached trust verdict so the next [`is_installed`] walks the
    /// stores again - the original checks the root certificate on every start.
    pub fn reset_trust(&self) {
        self.trusted.store(0, Ordering::Relaxed);
    }

    /// Human-readable certificate info (mirrors GetCertificateInfo).
    pub fn info(&self) -> String {
        match self.load() {
            Some(rc) => {
                if let Ok((_, parsed)) = x509_parser::parse_x509_certificate(&rc.der) {
                    format!(
                        "Subject: {}
Issuer: {}
Valid from: {}
Valid to: {}
Serial: {}",
                        parsed.tbs_certificate.subject(),
                        parsed.tbs_certificate.issuer(),
                        parsed.tbs_certificate.validity.not_before,
                        parsed.tbs_certificate.validity.not_after,
                        parsed.tbs_certificate.serial
                    )
                } else {
                    "无法解析证书".to_string()
                }
            }
            None => "证书尚未生成".to_string(),
        }
    }
}

/// Encoding flags of the certificates in the stores
/// (`X509_ASN_ENCODING | PKCS_7_ASN_ENCODING`).
const CERT_ENCODING: u32 = crypt::X509_ASN_ENCODING | crypt::PKCS_7_ASN_ENCODING;

/// `L"Root"`: the system certificate store to search (`pvPara` of
/// `CERT_STORE_PROV_SYSTEM_W`).
const ROOT_STORE_W: [u16; 5] = [b'R' as u16, b'o' as u16, b'o' as u16, b't' as u16, 0];

/// Whether the **machine** Windows Root store holds a certificate whose DER
/// encoding equals `der`. This is the store the original inspects; a copy in
/// the current user's store alone is not enough (a service or another user
/// would not see it).
///
/// `CERT_FIND_ANY` walks the store certificate by certificate and every DER is
/// compared with `der`, so nothing but the exact certificate counts.
fn store_has_cert(der: &[u8]) -> bool {
    if der.is_empty() {
        return false;
    }
    if let Some(store) = StoreHandle::open(crypt::CERT_SYSTEM_STORE_LOCAL_MACHINE) {
        return store.contains(der);
    }
    false
}

/// An open certificate store handle, closed on drop.
struct StoreHandle(crypt::HCERTSTORE);

impl StoreHandle {
    /// Open a system store (`Root`) in the given location
    /// (`CERT_SYSTEM_STORE_LOCAL_MACHINE` / `CERT_SYSTEM_STORE_CURRENT_USER`).
    ///
    /// `CERT_STORE_READONLY_FLAG` is required: without it crypt32 opens the
    /// machine store for writing as well and fails with `ERROR_ACCESS_DENIED`
    /// when the process is not elevated, which would leave the trust query
    /// unanswered for every non-admin run.
    fn open(location: u32) -> Option<Self> {
        // SAFETY: `CERT_STORE_PROV_SYSTEM_W` selects the system-store provider,
        // so `pvPara` is read as the wide store name `L"Root"` and `dwFlags` as
        // the store location; the null handle is checked below.
        let store = unsafe {
            crypt::CertOpenStore(
                crypt::CERT_STORE_PROV_SYSTEM_W,
                CERT_ENCODING,
                0,
                location | crypt::CERT_STORE_READONLY_FLAG,
                ROOT_STORE_W.as_ptr().cast(),
            )
        };
        if store.is_null() {
            None
        } else {
            Some(Self(store))
        }
    }

    /// Whether the store holds a certificate whose DER encoding equals `der`.
    fn contains(&self, der: &[u8]) -> bool {
        // `CertFindCertificateInStore` releases the context handed back as
        // `pPrevCertContext` itself ("This function frees the CERT_CONTEXT
        // referenced by non-NULL values of this parameter"), so only the context
        // that ends the walk may be freed here. Freeing `prev` as well would
        // release the same context twice and corrupt the heap.
        let mut prev: *const crypt::CERT_CONTEXT = std::ptr::null();
        loop {
            // SAFETY: `prev` is null on the first iteration and otherwise the
            // context returned by the previous iteration, which the callee owns
            // from here on; a null return is checked below.
            let ctx = unsafe {
                crypt::CertFindCertificateInStore(
                    self.0,
                    CERT_ENCODING,
                    0,
                    crypt::CERT_FIND_ANY,
                    std::ptr::null(),
                    prev,
                )
            };
            if ctx.is_null() {
                return false;
            }
            prev = ctx;
            // SAFETY: `ctx` points to a live `CERT_CONTEXT` whose
            // `pbCertEncoded` buffer holds `cbCertEncoded` readable bytes.
            let same = unsafe {
                let c = &*ctx;
                !c.pbCertEncoded.is_null()
                    && c.cbCertEncoded as usize == der.len()
                    && std::slice::from_raw_parts(c.pbCertEncoded, der.len()) == der
            };
            if same {
                // SAFETY: `prev` is the context just examined and the walk ends
                // here, so it is the caller's to release.
                unsafe { crypt::CertFreeCertificateContext(prev) };
                return true;
            }
        }
    }
}

impl Drop for StoreHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` comes from `CertOpenStore` and is not used afterwards.
        unsafe { crypt::CertCloseStore(self.0, 0) };
    }
}

impl StoreHandle {
    /// Append every certificate in this store as DER, skipping entries without
    /// an encoded body. Consumers ignore certificates they cannot parse.
    fn add_certificates(&self, out: &mut Vec<CertificateDer<'static>>) {
        // `CertEnumCertificatesInStore` frees the context handed back as
        // `pPrevCertContext` itself (like `CertFindCertificateInStore`), so the
        // walk must not release it again; a null return ends it.
        let mut prev: *mut crypt::CERT_CONTEXT = std::ptr::null_mut();
        loop {
            // SAFETY: `prev` is null or the context from the previous iteration,
            // which the callee owns from here on; a null return is checked.
            let ctx = unsafe { crypt::CertEnumCertificatesInStore(self.0, prev) };
            if ctx.is_null() {
                break;
            }
            prev = ctx;
            // SAFETY: `ctx` is a live context; `pbCertEncoded` is checked and
            // holds `cbCertEncoded` readable bytes.
            let der = unsafe {
                let c = &*ctx;
                if c.pbCertEncoded.is_null() || c.cbCertEncoded == 0 {
                    continue;
                }
                std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
            };
            out.push(CertificateDer::from(der));
        }
    }
}

/// Every certificate in the machine and current-user `ROOT` stores, as DER.
pub(crate) fn system_root_certs() -> Vec<CertificateDer<'static>> {
    let mut certs = Vec::new();
    for location in [
        crypt::CERT_SYSTEM_STORE_LOCAL_MACHINE,
        crypt::CERT_SYSTEM_STORE_CURRENT_USER,
    ] {
        if let Some(store) = StoreHandle::open(location) {
            store.add_certificates(&mut certs);
        }
    }
    certs
}

/// The Windows `ROOT` trust anchors that .NET's `SslStream`/`X509Chain` sees:
/// the machine and current-user stores merged. Roots rustls cannot use are
/// skipped; an empty result means the caller should fall back to a bundled set.
pub(crate) fn system_root_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for der in system_root_certs() {
        let _ = roots.add(der);
    }
    roots
}

impl Default for CertificateManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Cache of generated leaf certificates (per SNI).
///
/// Entries expire with the leaf itself. The original `CertService` sets an
/// absolute cache expiration, so a long-running proxy never hands out a stale
/// (expired) leaf after the root is regenerated or the 300-day CA window slides.
type LeafCacheEntry = (Vec<u8>, Vec<u8>, SystemTime);

#[derive(Default)]
pub struct LeafCache {
    map: Mutex<HashMap<String, LeafCacheEntry>>,
}

const LEAF_CACHE_MAX: usize = 512;

impl LeafCache {
    pub fn get_or_create(
        &self,
        sni: &str,
        cm: &CertificateManager,
        root: &Arc<RootCertificate>,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let now = SystemTime::now();
        {
            if let Ok(mut g) = self.map.lock() {
                if let Some((cert, key, not_after)) = g.get(sni) {
                    if now < *not_after {
                        return Some((cert.clone(), key.clone()));
                    }
                    g.remove(sni);
                }
            }
        }
        let (cert, key, not_after) = cm.leaf_for(sni, root).ok()?;
        if SystemTime::now() >= not_after {
            return None;
        }
        if let Ok(mut g) = self.map.lock() {
            g.retain(|_, (_, _, expires)| SystemTime::now() < *expires);
            if g.len() >= LEAF_CACHE_MAX {
                if let Some(evict) = g.keys().next().cloned() {
                    g.remove(&evict);
                }
            }
            g.insert(sni.to_string(), (cert.clone(), key.clone(), not_after));
        }
        Some((cert, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DER that no store holds must not be reported as installed.
    #[test]
    fn store_does_not_report_an_unknown_certificate() {
        assert!(!store_has_cert(&[]));
        assert!(!store_has_cert(&[0x30, 0x00]));
    }

    /// Reads the DER of one certificate the given store really holds, so the
    /// lookup can be checked against a certificate the machine has.
    fn first_cert_der(location: u32) -> Option<Vec<u8>> {
        let store = StoreHandle::open(location)?;
        // SAFETY: a null `pPrevCertContext` starts the walk; the returned
        // context is released below.
        let ctx = unsafe {
            crypt::CertFindCertificateInStore(
                store.0,
                CERT_ENCODING,
                0,
                crypt::CERT_FIND_ANY,
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if ctx.is_null() {
            return None;
        }
        // SAFETY: `ctx` is live and `pbCertEncoded` holds `cbCertEncoded` bytes.
        let der = unsafe {
            let c = &*ctx;
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
        };
        // SAFETY: the walk stops here, so this context is the caller's to free.
        unsafe { crypt::CertFreeCertificateContext(ctx) };
        Some(der)
    }

    /// The lookup has to find certificates the machine really has, otherwise even
    /// an installed certificate would be reported as untrusted, and the match has
    /// to be on the encoding rather than on the subject name.
    #[test]
    fn store_finds_certificates_the_machine_has() {
        // A fresh image can have an empty machine root store; the negative
        // lookups above still hold, and there is nothing positive to check.
        let Some(der) = first_cert_der(crypt::CERT_SYSTEM_STORE_LOCAL_MACHINE) else {
            return;
        };
        assert!(store_has_cert(&der));
        let mut altered = der.clone();
        altered[10] ^= 0xff;
        assert!(!store_has_cert(&altered));
    }

    /// Repeated walks must not corrupt the heap: `CertFindCertificateInStore`
    /// releases the context passed as `pPrevCertContext` itself, so releasing it
    /// a second time would be a double free.
    #[test]
    fn repeated_store_lookups_stay_clean() {
        let der = first_cert_der(crypt::CERT_SYSTEM_STORE_LOCAL_MACHINE)
            .expect("no certificate in the machine root store");
        for _ in 0..200 {
            assert!(store_has_cert(&der));
            assert!(!store_has_cert(&[0x30, 0x00]));
        }
    }

    /// The root the system is asked to trust carries the original's identity -
    /// the subject `CertificateConstants` hard-codes ("确保兼容性"), the same CA
    /// constraints and the same key usages. Built without touching the files this
    /// program keeps in its data directory.
    #[test]
    fn the_root_carries_the_originals_identity() {
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let cert = root_params().self_signed(&key).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

        let subject = parsed.subject().to_string();
        assert!(subject.contains("CN=SteamTools Certificate"), "{subject}");
        assert!(subject.contains("O=BeyondDimension"), "{subject}");
        assert!(subject.contains("OU=Technical Department"), "{subject}");
        assert!(subject.contains("C=CN"), "{subject}");

        let bc = parsed.basic_constraints().unwrap().unwrap();
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(1));

        let ku = parsed.key_usage().unwrap().unwrap();
        assert!(ku.value.digital_signature());
        assert!(ku.value.key_cert_sign());
        assert!(ku.value.crl_sign());

        // The original also puts the name into the SAN, and the certificate is
        // issued with the one-day back-dating the chain check needs.
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        assert!(
            format!("{:?}", san.value.general_names).contains("SteamTools Certificate"),
            "{:?}",
            san.value.general_names
        );
        assert!(
            parsed.validity().not_before.timestamp() < OffsetDateTime::now_utc().unix_timestamp()
        );
    }

    /// `CertificateManagerImpl` computes both ends from `DateTime.Today`, so the
    /// root's window is anchored on the local date's midnight rather than on the
    /// moment the certificate happens to be generated at.
    #[test]
    fn the_root_window_is_anchored_on_the_local_date() {
        let anchor = local_midnight_utc();
        let now = OffsetDateTime::now_utc();
        let age = now.unix_timestamp() - anchor.unix_timestamp();
        assert!((0..25 * 3600).contains(&age), "anchor age {age}s");
        let params = root_params();
        assert_eq!(
            params.not_before.unix_timestamp(),
            anchor.unix_timestamp() - 86400
        );
        assert_eq!(
            params.not_after.unix_timestamp(),
            anchor.unix_timestamp() + CERT_VALID_DAYS * 86400
        );
    }

    /// The leaf mirrors `CreateEndCertificate`: CA=false, the two key usages,
    /// both EKUs, a CA-derived Authority Key Identifier, a Subject Key
    /// Identifier, and the domain plus machine name plus both loopback
    /// addresses in the SAN.
    #[test]
    fn the_leaf_carries_the_originals_extensions() {
        let root = test_root();
        let cm = CertificateManager::with_root(root.clone());
        let (der, _key, _not_after) = cm.leaf_for("example.com", &root).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();

        let bc = parsed.basic_constraints().unwrap().unwrap();
        assert!(!bc.value.ca);
        let ku = parsed.key_usage().unwrap().unwrap();
        assert!(ku.value.digital_signature());
        assert!(ku.value.key_encipherment());
        assert!(!ku.value.key_cert_sign());

        let eku = parsed.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth);
        assert!(eku.value.client_auth);

        let oids: Vec<String> = parsed
            .extensions()
            .iter()
            .map(|ext| ext.oid.to_string())
            .collect();
        assert!(oids.contains(&"2.5.29.35".to_string()), "no AKI: {oids:?}");
        assert!(oids.contains(&"2.5.29.14".to_string()), "no SKI: {oids:?}");

        let san = parsed.subject_alternative_name().unwrap().unwrap();
        let names = format!("{:?}", san.value.general_names);
        assert!(names.contains("example.com"), "{names}");
        // The debug form of an IP SAN is the raw address array.
        assert!(names.contains("127, 0, 0, 1"), "{names}");
        assert!(names.contains("0, 0, 0, 0, 0, 0, 0, 1"), "{names}");
    }

    /// A cached verdict must not survive into the next start: `proxy::start`
    /// calls this before asking, so an externally installed or removed root is
    /// seen by the next start instead of a process restart.
    #[test]
    fn resetting_the_trust_verdict_forces_a_fresh_probe() {
        let root = test_root();
        let cm = CertificateManager::with_root(root);
        cm.trusted.store(2, std::sync::atomic::Ordering::Relaxed);
        cm.reset_trust();
        assert_eq!(cm.trusted.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    /// A ClientHello without SNI gets the leaf the original issues for a null
    /// name: an empty `CN` (its `Add("")` throws and is swallowed) and only the
    /// machine name plus both loopback addresses in the SAN, so a client that
    /// dials `https://127.0.0.1` can still complete the handshake.
    #[test]
    fn a_leaf_without_sni_covers_the_local_names() {
        let root = test_root();
        let cm = CertificateManager::with_root(root.clone());
        let (der, _key, _not_after) = cm.leaf_for("", &root).unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();

        let cn = parsed.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap_or(""), "");

        let san = parsed.subject_alternative_name().unwrap().unwrap();
        let names = format!("{:?}", san.value.general_names);
        assert!(names.contains("127, 0, 0, 1"), "{names}");
        assert!(names.contains("0, 0, 0, 0, 0, 0, 0, 1"), "{names}");
    }

    /// The Windows `ROOT` walk must yield anchors on a normal machine; running
    /// the enumeration at test time catches a wrong context walk or an empty
    /// store, which would otherwise silently fall back to webpki.
    #[test]
    fn the_windows_root_store_yields_anchors() {
        assert!(
            !system_root_certs().is_empty(),
            "the Windows ROOT stores yielded no certificates"
        );
        assert!(
            !system_root_store().is_empty(),
            "the Windows ROOT stores yielded no usable rustls anchors"
        );
    }
}
