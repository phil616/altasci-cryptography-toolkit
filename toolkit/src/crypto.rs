use crate::memory::LockedBytes;
use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::{
    hash::{MessageDigest, hash},
    md::Md,
    pkcs5,
    pkey::Id,
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    stack::Stack,
    x509::{X509, X509StoreContext, store::X509StoreBuilder},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const DEMO: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const DEFAULT_SALT: &[u8] = b"AltasCI/HKDF-SHA256/default-salt/v1";

fn python_bytes(value: &[u8], out: &mut [u8]) -> Option<()> {
    let (&quote, body) = value.strip_prefix(b"b")?.split_first()?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }
    let mut bytes = body.strip_suffix(&[quote])?.iter().copied();
    for slot in out {
        *slot = match bytes.next()? {
            b'\\' => match bytes.next()? {
                b'x' => {
                    let hi = char::from(bytes.next()?).to_digit(16)?;
                    let lo = char::from(bytes.next()?).to_digit(16)?;
                    (hi * 16 + lo) as u8
                }
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                c @ (b'\\' | b'\'' | b'"') => c,
                _ => return None,
            },
            c if c.is_ascii() => c,
            _ => return None,
        };
    }
    bytes.next().is_none().then_some(())
}

pub(crate) fn master(value: &str) -> Result<LockedBytes> {
    if value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err("主密钥输入必须为单行文本".into());
    }
    let mut key = LockedBytes::new(32)?;
    let raw = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if raw.len() == 64 && hex::decode_to_slice(raw, &mut key).is_ok() {
        return Ok(key);
    }
    let ok = if value.len() == 95 && value.split(':').count() == 32 {
        value
            .split(':')
            .zip(key.iter_mut())
            .all(|(pair, byte)| hex::decode_to_slice(pair, std::slice::from_mut(byte)).is_ok())
    } else if value.len() == 44 && value.ends_with('=') {
        STANDARD.decode_slice(value, &mut key).ok() == Some(32)
    } else {
        python_bytes(value.as_bytes(), &mut key).is_some()
    };
    if !ok {
        return Err("主密钥编码无效，解码后必须恰好为 32 字节".into());
    }
    Ok(key)
}

#[derive(Clone, Copy, PartialEq, Default)]
pub enum Encoding {
    #[default]
    Hex,
    Base64,
    Colon,
}
impl Encoding {
    fn encode(self, bytes: &[u8]) -> String {
        match self {
            Self::Hex => hex::encode(bytes),
            Self::Base64 => STANDARD.encode(bytes),
            Self::Colon => {
                use std::fmt::Write;
                let mut result = String::with_capacity(bytes.len() * 3);
                for (i, byte) in bytes.iter().enumerate() {
                    if i > 0 {
                        result.push(':');
                    }
                    write!(result, "{byte:02x}").expect("writing into a String");
                }
                result
            }
        }
    }
}

pub struct SecretResult {
    pub bytes: LockedBytes,
    pub encoding: Encoding,
}

impl SecretResult {
    pub fn expose(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(self.encoding.encode(&self.bytes))
    }
}

pub fn hkdf_parameters(domain: &str, salt: &str, size: usize) -> Result<(String, Vec<u8>)> {
    if domain.is_empty() || domain.len() > 128 || domain.bytes().any(|b| b.is_ascii_control()) {
        return Err("域必须为 1–128 字节，且不能包含控制字符".into());
    }
    if !matches!(size, 16 | 24 | 32) {
        return Err("长度须为 16、24 或 32 字节".into());
    }
    if salt.len() > 516 || salt.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err("Salt 长度超限或包含无效字符".into());
    }
    let salt = match salt {
        "" => DEFAULT_SALT.to_vec(),
        s if s.starts_with("hex:") => hex::decode(&s[4..]).map_err(|_| "Salt 的 hex 编码无效")?,
        s if s.starts_with("text:") => s.as_bytes()[5..].to_vec(),
        _ => return Err("Salt 须留空或使用 hex: / text: 前缀".into()),
    };
    if !(1..=256).contains(&salt.len()) {
        return Err("Salt 必须为 1–256 字节".into());
    }
    Ok((format!("AltasCI/HKDF/v1/domain/{domain}"), salt))
}

pub fn derive(
    value: &str,
    domain: &str,
    salt: &str,
    size: usize,
    encoding: Encoding,
) -> Result<SecretResult> {
    let (info, salt) = hkdf_parameters(domain, salt, size)?;
    let key = master(value)?;
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha256())?;
    ctx.set_hkdf_key(&key)?;
    ctx.set_hkdf_salt(&salt)?;
    ctx.add_hkdf_info(info.as_bytes())?;
    let mut out = LockedBytes::new(size)?;
    if ctx.derive(Some(&mut out))? != size {
        return Err("OpenSSL 返回长度异常".into());
    }
    Ok(SecretResult {
        bytes: out,
        encoding,
    })
}

/// Exercise the full legacy protocol against a public known-answer vector before key entry.
#[cfg(not(windows))]
pub fn check_hkdf() -> Result<()> {
    let sample = derive(DEMO, "infra/altasci_db_core/admin", "", 32, Encoding::Hex)?;
    if sample.expose().as_str()
        != "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665"
    {
        return Err("HKDF 协议自检失败".into());
    }
    Ok(())
}

pub fn password_salt(salt_hex: &str) -> Result<Vec<u8>> {
    let salt = hex::decode(salt_hex).map_err(|_| "请输入 16 字节 Salt 的 hex 编码")?;
    if salt.len() != 16 {
        return Err("Salt 需要 32 个 hex 字符".into());
    }
    Ok(salt)
}

pub fn password(pass: &str, salt_hex: &str) -> Result<SecretResult> {
    if pass.is_empty() {
        return Err("请输入主口令".into());
    }
    let salt = password_salt(salt_hex)?;
    let mut key = LockedBytes::new(32)?;
    pkcs5::pbkdf2_hmac(
        pass.as_bytes(),
        &salt,
        600_000,
        MessageDigest::sha256(),
        &mut key,
    )?;
    Ok(SecretResult {
        bytes: key,
        encoding: Encoding::Base64,
    })
}

pub fn random(size: usize, encoding: Encoding) -> Result<SecretResult> {
    let mut out = LockedBytes::new(size)?;
    rand_bytes(&mut out)?;
    Ok(SecretResult {
        bytes: out,
        encoding,
    })
}

pub fn digest(text: &str, sha512: bool) -> Result<String> {
    let md = if sha512 {
        MessageDigest::sha512()
    } else {
        MessageDigest::sha256()
    };
    Ok(hex::encode(hash(md, text.as_bytes())?))
}

pub fn certificate(chain: &str, anchors: &str, verify: bool) -> Result<String> {
    let mut certs = X509::stack_from_pem(chain.as_bytes())
        .map_err(|_| "证书 PEM 无效")?
        .into_iter();
    let cert = certs.next().ok_or("请粘贴 PEM 证书")?;
    if !verify {
        let fingerprint = Encoding::Colon.encode(&cert.digest(MessageDigest::sha256())?);
        return Ok(format!(
            "SHA-256 指纹\n{fingerprint}\n\n{}",
            String::from_utf8(cert.to_text()?)?
        ));
    }
    let roots = X509::stack_from_pem(anchors.as_bytes()).map_err(|_| "根证书 PEM 无效")?;
    if roots.is_empty() {
        return Err("请提供独立可信来源的根证书".into());
    }
    let mut store = X509StoreBuilder::new()?;
    for root in roots {
        store.add_cert(root)?;
    }
    let mut intermediates = Stack::new()?;
    for intermediate in certs {
        intermediates.push(intermediate)?;
    }
    let mut ctx = X509StoreContext::new()?;
    let (ok, error, depth) = ctx.init(&store.build(), &cert, &intermediates, |ctx| {
        Ok((ctx.verify_cert()?, ctx.error(), ctx.error_depth()))
    })?;
    if !ok {
        return Err(format!("证书链验证失败（深度 {depth}）· {error}").into());
    }
    Ok("证书链验证通过。信任锚为本次提供的根证书。".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_existing_subkeys_in_all_master_encodings() {
        let bytes: Vec<u8> = (0..32).collect();
        let py = bytes
            .iter()
            .map(|b| format!("\\x{b:02x}"))
            .collect::<String>();
        for key in [
            DEMO.to_owned(),
            format!("0X{}", DEMO.to_uppercase()),
            Encoding::Colon.encode(&bytes),
            STANDARD.encode(&bytes),
            format!("b'{py}'"),
        ] {
            assert_eq!(
                derive(&key, "infra/altasci_db_core/admin", "", 32, Encoding::Hex)
                    .unwrap()
                    .expose()
                    .as_str(),
                "03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665"
            );
        }
        assert_eq!(
            derive(DEMO, "storage/db-prod", "hex:00ff10", 16, Encoding::Base64)
                .unwrap()
                .expose()
                .as_str(),
            "TYGrOIGw9DfPWMlChK7I2Q=="
        );
        assert_eq!(
            derive(DEMO, "storage/db-prod", "text:测试", 24, Encoding::Colon)
                .unwrap()
                .expose()
                .as_str(),
            "10:5c:b7:39:ae:93:a6:26:7f:79:ca:86:7c:87:4c:46:f0:ae:4f:7c:ec:10:ea:b0"
        );
    }
    #[test]
    fn rejects_invalid_recovery_parameters() {
        for (domain, salt, size) in [
            ("", "", 32),
            ("bad\tdomain", "", 32),
            ("ok", "hex:f", 32),
            ("ok", "text:", 32),
            ("ok", "", 17),
        ] {
            assert!(derive(DEMO, domain, salt, size, Encoding::Hex).is_err());
        }
        assert!(master(&format!("{}B=", "A".repeat(42))).is_err());
        assert!(master("b'bad\\escape'").is_err());
        assert!(derive(DEMO, &"域".repeat(43), "", 32, Encoding::Hex).is_err());
    }
    #[test]
    fn openssl_utilities() {
        assert_eq!(
            password("fixture", "000102030405060708090a0b0c0d0e0f")
                .unwrap()
                .expose()
                .as_str(),
            "8v3Ke3GUJyCUP6BjbO+kEgrqfdXM41ReuV5BebtkSHA="
        );
        assert!(password("fixture", "abcd").is_err());
        assert_eq!(
            digest("abc", false).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            STANDARD
                .decode(random(32, Encoding::Base64).unwrap().expose().as_str())
                .unwrap()
                .len(),
            32
        );
        assert!(certificate("not a certificate", "", false).is_err());
    }
}

#[cfg(test)]
mod certificate_tests {
    use super::*;
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::{PKey, Private},
        x509::{X509NameBuilder, extension::BasicConstraints},
    };

    fn issue(name: &str, issuer: Option<(&X509, &PKey<Private>)>) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(
            &Asn1Integer::from_bn(&BigNum::from_u32(if issuer.is_some() { 2 } else { 1 }).unwrap())
                .unwrap(),
        )
        .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(issuer.map_or(&*subject, |(cert, _)| cert.subject_name()))
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let mut constraints = BasicConstraints::new();
        if issuer.is_none() {
            constraints.ca();
        }
        cert.append_extension(constraints.critical().build().unwrap())
            .unwrap();
        cert.sign(issuer.map_or(&key, |(_, k)| k), MessageDigest::sha256())
            .unwrap();
        (cert.build(), key)
    }

    #[test]
    fn inspects_leaf_and_checks_explicit_trust() {
        let (root, key) = issue("Test root", None);
        let (leaf, _) = issue("Test leaf", Some((&root, &key)));
        let (other, _) = issue("Other root", None);
        let pem = |cert: X509| String::from_utf8(cert.to_pem().unwrap()).unwrap();
        let leaf = pem(leaf);
        assert!(certificate(&leaf, "", false).unwrap().contains("Test leaf"));
        assert!(certificate(&leaf, &pem(root), true).is_ok());
        assert!(certificate(&leaf, &pem(other), true).is_err());
        assert!(certificate(&leaf, "", true).is_err());
    }
}
