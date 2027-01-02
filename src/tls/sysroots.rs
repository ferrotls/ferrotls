//! Platform certificate stores (Windows, macOS/iOS): the trusted root certificates as DER blobs.
//!
//! Zero crates: plain `extern` declarations against the operating system's own libraries (crypt32 on Windows,
//! Security and CoreFoundation on Apple systems). Every function here only READS the store.
//!
//! STATUS: IMPLEMENTED, NEVER RUN. This development machine is Linux only. The declarations are type-checked on
//! Linux (`RUSTFLAGS="--cfg ferro_check_ffi" cargo check`), and the handling of what the OS returns is unit-tested
//! with fake data, but the calls themselves have not been executed on Windows or macOS.
//!
//! Known limits (documented, fail closed):
//!  * Windows: the ROOT store of the current user (which includes the machine's roots and policy-installed ones).
//!    Windows adds some Microsoft-program roots lazily, on first use; a root that is not installed yet is simply
//!    absent here, so a server chaining to it is refused rather than trusted wrongly.
//!  * Apple: Apple's built-in anchors (`SecTrustCopyAnchorCertificates`). Roots an administrator or user added to
//!    the keychain, and per-certificate trust settings, are NOT consulted; supply those with `from_pem_bundle`.
//!  * No revocation data from the OS is used.

#![allow(non_snake_case, non_camel_case_types, dead_code)]

/// Upper bound on certificates taken from the OS and on the size of one (a store with thousands of entries or one
/// with a multi-megabyte "certificate" is not a root store this library should trust to be sane).
const MAX_CERTS: usize = 4096;
const MAX_CERT_LEN: usize = 64 * 1024;

/// Copies `len` bytes at `ptr`, refusing null, empty and oversized blobs.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes if it is non-null.
unsafe fn blob(ptr: *const u8, len: usize) -> Option<Vec<u8>> {
    if ptr.is_null() || len == 0 || len > MAX_CERT_LEN {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, len).to_vec())
}

#[cfg(any(windows, ferro_check_ffi))]
mod win {
    use super::*;
    use core::ffi::c_void;

    type HCERTSTORE = *mut c_void;

    /// `CERT_CONTEXT` from wincrypt.h (the leading fields are all this module reads).
    #[repr(C)]
    struct CERT_CONTEXT {
        dwCertEncodingType: u32,
        pbCertEncoded: *mut u8,
        cbCertEncoded: u32,
        pCertInfo: *mut c_void,
        hCertStore: HCERTSTORE,
    }

    #[cfg_attr(windows, link(name = "crypt32"))]
    extern "system" {
        fn CertOpenSystemStoreW(hProv: usize, szSubsystemProtocol: *const u16) -> HCERTSTORE;
        fn CertEnumCertificatesInStore(hCertStore: HCERTSTORE, pPrevCertContext: *const CERT_CONTEXT) -> *const CERT_CONTEXT;
        fn CertCloseStore(hCertStore: HCERTSTORE, dwFlags: u32) -> i32;
        fn CertFreeCertificateContext(pCertContext: *const CERT_CONTEXT) -> i32;
    }

    /// Closes the store on every exit path.
    struct Store(HCERTSTORE);
    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful CertOpenSystemStoreW and is closed exactly once.
            unsafe { CertCloseStore(self.0, 0) };
        }
    }

    pub fn root_certs() -> Result<Vec<Vec<u8>>, String> {
        let name: Vec<u16> = "ROOT".encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `name` is a valid NUL-terminated UTF-16 string that outlives the call; 0 = default provider.
        let h = unsafe { CertOpenSystemStoreW(0, name.as_ptr()) };
        if h.is_null() {
            return Err(format!("CertOpenSystemStoreW(ROOT) failed: {}", std::io::Error::last_os_error()));
        }
        let store = Store(h);
        let mut out = Vec::new();
        let mut prev: *const CERT_CONTEXT = std::ptr::null();
        loop {
            // SAFETY: `store.0` is open; `prev` is null or the context returned by the previous call. The call
            // frees `prev` itself, so it is never used again after being passed in.
            let cur = unsafe { CertEnumCertificatesInStore(store.0, prev) };
            if cur.is_null() {
                break;
            }
            prev = cur;
            // SAFETY: `cur` is a valid CERT_CONTEXT until the next enumeration call; the blob is copied now.
            let der = unsafe { blob((*cur).pbCertEncoded, (*cur).cbCertEncoded as usize) };
            if let Some(d) = der {
                out.push(d);
            }
            if out.len() >= MAX_CERTS {
                // an unbounded store: refuse rather than trust a silently truncated list
                // SAFETY: `cur` is the context we still hold; enumeration is abandoned, so free it ourselves.
                unsafe { CertFreeCertificateContext(cur) };
                return Err("the Windows ROOT store has an implausible number of certificates".into());
            }
        }
        Ok(out)
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", ferro_check_ffi))]
mod apple {
    use super::*;
    use core::ffi::c_void;

    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDataRef = *const c_void;
    type SecCertificateRef = *const c_void;
    type OSStatus = i32;
    type CFIndex = isize;

    #[cfg_attr(any(target_os = "macos", target_os = "ios"), link(name = "CoreFoundation", kind = "framework"))]
    extern "C" {
        fn CFArrayGetCount(a: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(a: CFArrayRef, i: CFIndex) -> *const c_void;
        fn CFDataGetBytePtr(d: CFDataRef) -> *const u8;
        fn CFDataGetLength(d: CFDataRef) -> CFIndex;
        fn CFRelease(o: CFTypeRef);
    }

    #[cfg_attr(any(target_os = "macos", target_os = "ios"), link(name = "Security", kind = "framework"))]
    extern "C" {
        fn SecTrustCopyAnchorCertificates(anchors: *mut CFArrayRef) -> OSStatus;
        fn SecCertificateCopyData(cert: SecCertificateRef) -> CFDataRef;
    }

    pub fn root_certs() -> Result<Vec<Vec<u8>>, String> {
        let mut arr: CFArrayRef = std::ptr::null();
        // SAFETY: `arr` is a valid out-pointer. On success the array is owned by us ("Copy" rule) and is released below.
        let st = unsafe { SecTrustCopyAnchorCertificates(&mut arr) };
        if st != 0 || arr.is_null() {
            return Err(format!("SecTrustCopyAnchorCertificates failed (OSStatus {st})"));
        }
        let mut out = Vec::new();
        // SAFETY: `arr` is a valid CFArray of SecCertificateRef until released.
        let n = unsafe { CFArrayGetCount(arr) };
        let mut too_many = false;
        for i in 0..n.max(0) {
            if out.len() >= MAX_CERTS {
                too_many = true;
                break;
            }
            // SAFETY: `i` is within the array; the value is a SecCertificateRef owned by the array ("Get" rule).
            let cert = unsafe { CFArrayGetValueAtIndex(arr, i) };
            if cert.is_null() {
                continue;
            }
            // SAFETY: `cert` is a valid SecCertificateRef; the returned CFData is owned by us and released below.
            let data = unsafe { SecCertificateCopyData(cert) };
            if data.is_null() {
                continue;
            }
            // SAFETY: `data` is a valid CFData; its bytes are copied before the release.
            let der = unsafe { blob(CFDataGetBytePtr(data), CFDataGetLength(data).max(0) as usize) };
            // SAFETY: `data` was returned by a "Copy" function and is released exactly once.
            unsafe { CFRelease(data) };
            if let Some(d) = der {
                out.push(d);
            }
        }
        // SAFETY: `arr` was returned by a "Copy" function and is released exactly once.
        unsafe { CFRelease(arr) };
        if too_many {
            return Err("the system anchor list has an implausible number of certificates".into());
        }
        Ok(out)
    }
}

/// The platform's trusted root certificates (DER), or why they could not be read. Never an empty success.
pub fn platform_root_certs() -> Result<Vec<Vec<u8>>, String> {
    #[cfg(windows)]
    let r = win::root_certs();
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let r = apple::root_certs();
    #[cfg(not(any(windows, target_os = "macos", target_os = "ios")))]
    let r: Result<Vec<Vec<u8>>, String> = Err("no platform certificate store on this platform".into());
    match r {
        Ok(v) if v.is_empty() => Err("the platform certificate store returned no certificates".into()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_refuses_null_empty_and_oversized() {
        let data = [1u8, 2, 3];
        // SAFETY: valid pointer/length pairs, or null/zero which `blob` rejects before reading.
        unsafe {
            assert_eq!(blob(data.as_ptr(), 3), Some(vec![1, 2, 3]));
            assert_eq!(blob(std::ptr::null(), 3), None);
            assert_eq!(blob(data.as_ptr(), 0), None);
            assert_eq!(blob(data.as_ptr(), MAX_CERT_LEN + 1), None);
        }
    }

    #[test]
    #[cfg(not(any(windows, target_os = "macos", target_os = "ios")))]
    fn other_platforms_fail_closed() {
        assert!(platform_root_certs().is_err());
    }
}
