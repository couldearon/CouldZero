use base64::Engine;
use std::ptr;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

const ENC_PREFIX: &str = "dpapi:";

pub fn protect_secret(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    let bytes = plain.as_bytes();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return plain.to_string();
    }

    let encrypted = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let encoded = base64::engine::general_purpose::STANDARD.encode(encrypted);
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    format!("{ENC_PREFIX}{encoded}")
}

pub fn unprotect_secret(stored: &str) -> String {
    let Some(b64) = stored.strip_prefix(ENC_PREFIX) else {
        return stored.to_string();
    };
    let Ok(mut raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return String::new();
    };

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 || out_blob.pbData.is_null() {
        return String::new();
    }

    let decrypted = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let result = String::from_utf8_lossy(decrypted).into_owned();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    result
}
