use crate::types::AuthCache;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

pub struct AuthStore {
    auth_dir: PathBuf,
    io_lock: Mutex<()>,
}

impl AuthStore {
    pub fn new(auth_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&auth_dir);
        Self {
            auth_dir,
            io_lock: Mutex::new(()),
        }
    }

    pub fn auth_path(&self) -> PathBuf {
        self.auth_dir.join("vrc_auth.json")
    }

    pub fn device_id_path(&self) -> PathBuf {
        self.auth_dir.join("device_id.txt")
    }

    pub fn save(&self, cache: &AuthCache) -> Result<(), String> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.auth_dir).map_err(|e| format!("创建认证目录失败: {e}"))?;
        let mut json =
            serde_json::to_vec(cache).map_err(|e| format!("序列化认证缓存失败: {e}"))?;
        let enc_res = dpapi_protect(&json);
        json.fill(0);
        let enc = enc_res?;
        let text = format!(
            "dpapi:{}",
            base64::engine::general_purpose::STANDARD.encode(enc)
        );
        let target = self.auth_path();
        let tmp = self
            .auth_dir
            .join(format!("vrc_auth.{}.tmp", uuid::Uuid::new_v4().simple()));
        fs::write(&tmp, text).map_err(|e| format!("写入临时认证缓存失败: {e}"))?;
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("替换认证缓存失败: {e}"));
        }
        Ok(())
    }

    pub fn load(&self) -> Option<AuthCache> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.auth_path();
        let content = fs::read_to_string(&path).ok()?;
        let b64 = content.trim().strip_prefix("dpapi:")?;
        let enc = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        let mut raw = dpapi_unprotect(&enc).ok()?;
        let cache_res = serde_json::from_slice::<AuthCache>(&raw);
        raw.fill(0);
        let cache = cache_res.ok()?;
        if cache.auth.is_empty() {
            return None;
        }
        Some(cache)
    }

    pub fn clear(&self) {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = fs::remove_file(self.auth_path());
    }

    pub fn get_or_create_device_id(&self) -> String {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.device_id_path();
        if let Ok(existing) = fs::read_to_string(&path) {
            let t = existing.trim();
            if t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return t.to_ascii_lowercase();
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(uuid::Uuid::new_v4().as_bytes());
        hasher.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        let digest = hasher.finalize();
        let hex: String = digest.iter().take(20).map(|b| format!("{b:02x}")).collect();
        let _ = fs::create_dir_all(&self.auth_dir);
        let _ = fs::write(&path, &hex);
        hex
    }
}

pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    let cb_data = u32::try_from(plain.len()).map_err(|_| "DPAPI 输入数据过大".to_string())?;
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: cb_data,
            pbData: plain.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 || output.pbData.is_null() {
            return Err("Windows DPAPI CryptProtectData 失败".to_string());
        }
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData as _);
        Ok(slice)
    }
}

pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    let cb_data = u32::try_from(cipher.len()).map_err(|_| "DPAPI 密文数据过大".to_string())?;
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: cb_data,
            pbData: cipher.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        if ok == 0 || output.pbData.is_null() {
            return Err("Windows DPAPI CryptUnprotectData 失败".to_string());
        }
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData as _);
        Ok(slice)
    }
}

pub fn resolve_default_auth_dir(runtime_dir: &Path) -> (PathBuf, bool) {
    if let Ok(override_dir) = std::env::var("HOTUPLOAD_AUTH_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return (PathBuf::from(trimmed), true);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local_app_data)
            .join("VrcHotUpload")
            .join("auth");
        return (p, false);
    }
    (runtime_dir.join("auth"), false)
}
