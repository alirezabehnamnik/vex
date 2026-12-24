/// Where Android keeps the certificates it trusts, newest place first.
pub(crate) const CERTIFICATES: [&str; 2] = [
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
];

/// Checks certificates the way the system does.
#[cfg(not(target_os = "android"))]
pub(crate) fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
}

/// Read the system's certificate folders, since its own check is only reachable from Java. User-added certificates are not included, as for other apps.
#[cfg(target_os = "android")]
pub(crate) fn client() -> reqwest::ClientBuilder {
    let folder = CERTIFICATES
        .iter()
        .find_map(|dir| std::fs::read_dir(dir).ok());
    let trusted = folder
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|file| std::fs::read(file.path()).ok())
        .filter_map(|pem| reqwest::Certificate::from_pem(&pem).ok());
    reqwest::Client::builder().tls_certs_only(trusted)
}
