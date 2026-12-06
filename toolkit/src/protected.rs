#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Session;

#[cfg(not(windows))]
mod desktop {
    use crate::{
        crypto::{self, Encoding, Result, SecretResult},
        memory,
    };
    use cpui::Ui;
    use zeroize::{Zeroize, Zeroizing};

    pub struct Session(Zeroizing<String>);

    impl Session {
        pub fn new(check_key: bool) -> Result<Self> {
            memory::protect_entry()?;
            if check_key {
                crypto::check_hkdf()?;
            }
            Ok(Self(Default::default()))
        }

        pub fn edit(&mut self, ui: &mut Ui<'_>, key: bool) -> Result<bool> {
            let hint = if key {
                "Hex、0x、冒号 Hex、Base64 或 Python bytes"
            } else {
                "主口令"
            };
            Ok(ui
                .text_input(&mut self.0)
                .password()
                .placeholder(hint)
                .w_fill()
                .changed())
        }

        pub fn clear(&mut self) {
            self.0.zeroize();
        }

        pub fn derive(
            &mut self,
            domain: &str,
            salt: &str,
            size: usize,
            encoding: Encoding,
        ) -> Result<SecretResult> {
            memory::protect_entry()?;
            crypto::derive(&self.0, domain, salt, size, encoding)
        }

        pub fn password(&mut self, salt: &str) -> Result<SecretResult> {
            memory::protect_entry()?;
            crypto::password(&self.0, salt)
        }

        pub fn random(&mut self, size: usize, encoding: Encoding) -> Result<SecretResult> {
            memory::protect_entry()?;
            crypto::random(size, encoding)
        }
    }
}
#[cfg(not(windows))]
pub use desktop::Session;
