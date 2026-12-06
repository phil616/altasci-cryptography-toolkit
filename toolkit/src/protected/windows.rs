mod pages;
mod stack;

use crate::{
    crypto::{self, Encoding, Result, SecretResult},
    memory::LockedBytes,
};
use cpui::Ui;
use hkdf::Hkdf;
use pages::AwePages;
use sha2::Sha256;
use stack::LockedStack;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use zeroize::Zeroize;

enum Storage {
    Awe(AwePages),
    Locked(LockedBytes),
}
impl Storage {
    fn new(size: usize) -> Result<Self> {
        match AwePages::new(size) {
            Ok(pages) => Ok(Self::Awe(pages)),
            Err(awe) => LockedBytes::new(size)
                .map(Self::Locked)
                .map_err(|e| format!("无法建立受保护输入区。AWE：{awe}；VirtualLock：{e}").into()),
        }
    }
    fn bytes(&mut self) -> &mut [u8] {
        match self {
            Self::Awe(p) => p.bytes(),
            Self::Locked(p) => p,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Keyboard {
    Hex,
    Lower,
    Upper,
    Symbols,
}

pub struct Session {
    storage: Storage,
    stack: LockedStack,
    used: usize,
    keyboard: Keyboard,
    hex_password: bool,
}

impl Session {
    pub fn new(check_key: bool) -> Result<Self> {
        let mut session = Self {
            storage: Storage::new(4096)?,
            stack: LockedStack::new()
                .map_err(|e| format!("无法锁定派生工作栈，请检查进程工作集配额：{e}"))?,
            used: 0,
            keyboard: if check_key {
                Keyboard::Hex
            } else {
                Keyboard::Lower
            },
            hex_password: false,
        };
        if check_key {
            session.storage.bytes()[..crypto::DEMO.len()].copy_from_slice(crypto::DEMO.as_bytes());
            session.used = crypto::DEMO.len();
            let result = session.derive("infra/altasci_db_core/admin", "", 32, Encoding::Hex)?;
            session.clear();
            if result.expose().as_str()
                != "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665"
            {
                return Err("Windows HKDF 协议自检失败".into());
            }
        }
        Ok(session)
    }

    fn push(&mut self, byte: u8) -> Result<()> {
        if self.used == self.storage.bytes().len() {
            let capacity = self.used.checked_mul(2).ok_or("输入过长")?;
            let mut larger = Storage::new(capacity)?;
            self.stack.run(|| {
                larger.bytes()[..self.used].copy_from_slice(&self.storage.bytes()[..self.used])
            });
            self.storage = larger;
        }
        self.storage.bytes()[self.used] = byte;
        self.used += 1;
        Ok(())
    }

    pub fn edit(&mut self, ui: &mut Ui<'_>, key: bool) -> Result<bool> {
        let backend = match self.storage {
            Storage::Awe(_) => "AWE",
            Storage::Locked(_) => "VirtualLock",
        };
        ui.text(format_args!(
            "{backend} 锁页输入 · 已输入 {} 个字符",
            self.used
        ));
        ui.text("点击字符键输入。秘密只在锁定区拼接。").muted();
        let mut changed = false;
        if !key
            && ui
                .checkbox(&mut self.hex_password, "按 UTF-8 的 Hex 输入（含中文口令）")
                .changed()
        {
            self.clear();
            self.keyboard = if self.hex_password {
                Keyboard::Hex
            } else {
                Keyboard::Lower
            };
            changed = true;
        }
        if !self.hex_password {
            ui.select(
                &mut self.keyboard,
                &[
                    (Keyboard::Hex, "数字 / Hex"),
                    (Keyboard::Lower, "小写字母"),
                    (Keyboard::Upper, "大写字母"),
                    (Keyboard::Symbols, "符号"),
                ],
            );
        }
        let keys: &[u8] = match self.keyboard {
            Keyboard::Hex => b"0123456789abcdef",
            Keyboard::Lower => b"abcdefghijklmnopqrstuvwxyz",
            Keyboard::Upper => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Keyboard::Symbols => br##" !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##,
        };
        let mut pressed = None;
        ui.flow().w_fill().gap(4).children(|ui| {
            for &byte in keys {
                let label = if byte == b' ' {
                    "空格".to_owned()
                } else {
                    char::from(byte).to_string()
                };
                if ui.button(label).small().clicked() {
                    pressed = Some(byte);
                }
            }
        });
        if let Some(byte) = pressed {
            self.push(byte)?;
            changed = true;
        }
        ui.row().gap(8).children(|ui| {
            if ui.button("退格").small().clicked() && self.used > 0 {
                self.used -= 1;
                self.storage.bytes()[self.used].zeroize();
                changed = true;
            }
            if ui.button("清空输入").small().clicked() {
                self.clear();
                changed = true;
            }
        });
        Ok(changed)
    }

    pub fn clear(&mut self) {
        self.storage.bytes()[..self.used].zeroize();
        self.used = 0;
    }

    pub fn derive(
        &mut self,
        domain: &str,
        salt: &str,
        size: usize,
        encoding: Encoding,
    ) -> Result<SecretResult> {
        let (info, salt) = crypto::hkdf_parameters(domain, salt, size)?;
        let mut bytes = LockedBytes::new(size)?;
        let input = &self.storage.bytes()[..self.used];
        self.stack.run(|| -> Result<()> {
            let key = crypto::master(std::str::from_utf8(input)?)?;
            Hkdf::<Sha256>::new(Some(&salt), &key)
                .expand(info.as_bytes(), &mut bytes)
                .map_err(|_| "HKDF 输出长度无效")?;
            Ok(())
        })?;
        Ok(SecretResult { bytes, encoding })
    }

    pub fn password(&mut self, salt: &str) -> Result<SecretResult> {
        if self.used == 0 {
            return Err("请输入主口令".into());
        }
        let salt = crypto::password_salt(salt)?;
        let mut bytes = LockedBytes::new(32)?;
        let input = &self.storage.bytes()[..self.used];
        self.stack.run(|| -> Result<()> {
            let mut decoded;
            let password = if self.hex_password {
                if !input.len().is_multiple_of(2) {
                    return Err("UTF-8 Hex 需要偶数个字符".into());
                }
                decoded = LockedBytes::new(input.len() / 2)?;
                hex::decode_to_slice(input, &mut decoded).map_err(|_| "口令 Hex 无效")?;
                std::str::from_utf8(&decoded).map_err(|_| "口令须为有效 UTF-8")?;
                &decoded[..]
            } else {
                input
            };
            // The sequential RustCrypto implementation keeps its HMAC states on this stack.
            pbkdf2::pbkdf2_hmac::<Sha256>(password, &salt, 600_000, &mut bytes);
            Ok(())
        })?;
        Ok(SecretResult {
            bytes,
            encoding: Encoding::Base64,
        })
    }

    pub fn random(&mut self, size: usize, encoding: Encoding) -> Result<SecretResult> {
        let mut bytes = LockedBytes::new(size)?;
        let count = u32::try_from(size)?;
        let status = self.stack.run(|| unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                count,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        });
        if status < 0 {
            return Err(format!("Windows 随机数生成失败：{status:#x}").into());
        }
        Ok(SecretResult { bytes, encoding })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn enter(session: &mut Session, input: &[u8]) {
        session.clear();
        for &b in input {
            session.push(b).unwrap();
        }
    }

    #[test]
    fn protected_derivation_matches_openssl() {
        let mut s = Session::new(true).unwrap();
        enter(&mut s, crypto::DEMO.as_bytes());
        for (size, salt, encoding) in [
            (16, "hex:00ff10", Encoding::Base64),
            (24, "text:测试", Encoding::Colon),
            (32, "", Encoding::Hex),
        ] {
            let actual = s.derive("storage/db-prod", salt, size, encoding).unwrap();
            let expected =
                crypto::derive(crypto::DEMO, "storage/db-prod", salt, size, encoding).unwrap();
            assert_eq!(actual.expose().as_str(), expected.expose().as_str());
        }
        enter(&mut s, b"invalid");
        assert!(s.derive("storage/db-prod", "", 32, Encoding::Hex).is_err());
        s.clear();
        assert!(s.storage.bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn protected_password_matches_utf8_and_handles_growth() {
        let mut s = Session::new(false).unwrap();
        let salt = "000102030405060708090a0b0c0d0e0f";
        let pass = "口令!";
        s.hex_password = true;
        enter(&mut s, hex::encode(pass).as_bytes());
        assert_eq!(
            s.password(salt).unwrap().expose().as_str(),
            crypto::password(pass, salt).unwrap().expose().as_str()
        );
        enter(&mut s, b"ff");
        assert!(s.password(salt).is_err());
        s.hex_password = false;
        let long = "A".repeat(4101);
        enter(&mut s, long.as_bytes());
        assert_eq!(
            s.password(salt).unwrap().expose().as_str(),
            crypto::password(&long, salt).unwrap().expose().as_str()
        );
    }

    #[test]
    fn protected_random_and_result_visibility() {
        let mut s = Session::new(false).unwrap();
        let mut output = crate::Output::default();
        output.set_secret(s.random(32, Encoding::Hex));
        assert!(output.error.is_empty(), "{}", output.error);
        assert_eq!(output.secret.as_ref().unwrap().bytes.len(), 32);
        assert!(output.text.is_empty());
        assert!(!output.revealed);
        output.clear();
        assert!(output.secret.is_none());
    }

    #[test]
    #[ignore = "requires native Windows with SeLockMemoryPrivilege assigned"]
    fn native_awe_mapping() {
        let mut pages = AwePages::new(8193).unwrap();
        pages.bytes().fill(0x5a);
        assert!(pages.bytes().iter().all(|&b| b == 0x5a));
    }
}
