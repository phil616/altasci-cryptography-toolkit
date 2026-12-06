#![cfg_attr(windows, windows_subsystem = "windows")]
mod crypto;
mod memory;
mod protected;

use cpui::{App, Options, Ui};
use crypto::{Encoding, Result};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Default, Hash, PartialEq, Eq)]
enum Page {
    #[default]
    Key,
    Password,
    Digest,
    Random,
    Cert,
}
const PAGES: [(Page, &str, &str); 5] = [
    (Page::Key, "子密钥派生", "HKDF-SHA256 · AltasCI v1"),
    (
        Page::Password,
        "口令派生",
        "PBKDF2-HMAC-SHA256 · 600,000 次迭代 · Base64",
    ),
    (
        Page::Digest,
        "文本摘要",
        "openssl dgst · 对输入的 UTF-8 原始字节计算摘要",
    ),
    (Page::Random, "随机字节", "生成公开 Salt 或受保护的随机密钥"),
    (
        Page::Cert,
        "X.509 证书",
        "openssl x509 / verify · 读取证书详情或验证证书链",
    ),
];
const ENCODINGS: [(Encoding, &str); 3] = [
    (Encoding::Hex, "Hex"),
    (Encoding::Base64, "Base64"),
    (Encoding::Colon, "冒号 Hex"),
];

#[derive(Default)]
struct Output {
    text: Zeroizing<String>,
    secret: Option<crypto::SecretResult>,
    error: String,
    revealed: bool,
}
impl Output {
    fn clear(&mut self) {
        *self = Self::default();
    }
    fn set(&mut self, result: Result<String>) {
        self.clear();
        match result {
            Ok(s) => self.text = Zeroizing::new(s),
            Err(e) => self.error = e.to_string(),
        }
    }
    fn set_secret(&mut self, result: Result<crypto::SecretResult>) {
        self.clear();
        match result {
            Ok(secret) => self.secret = Some(secret),
            Err(e) => self.error = e.to_string(),
        }
    }
    fn show(&mut self, ui: &mut Ui<'_>, multiline: bool) {
        if !self.error.is_empty() {
            let danger = ui.theme().danger;
            ui.text(&self.error).text_color(danger);
        }
        if self.text.is_empty() && self.secret.is_none() {
            return;
        }
        ui.separator();
        ui.row().gap(12).items_center().children(|ui| {
            ui.text("结果").font_medium();
            if self.secret.is_some() {
                ui.checkbox(&mut self.revealed, "显示结果");
            }
            if ui.button("复制结果").clicked() {
                if let Some(secret) = &self.secret {
                    ui.copy_text(secret.expose().as_str());
                } else {
                    ui.copy_text(self.text.as_str());
                }
            }
            if ui.button("清除结果").clicked() {
                self.clear();
            }
        });
        if self.text.is_empty() && self.secret.is_none() {
            return;
        }
        if let Some(secret) = &self.secret {
            if self.revealed {
                ui.text_input(&mut secret.expose()).w_fill().read_only();
            } else {
                ui.text("结果已隐藏。显示或复制将把明文交给桌面或系统剪贴板。")
                    .muted();
            }
            return;
        }
        if multiline {
            ui.textarea(&mut self.text)
                .multiline(10)
                .w_fill()
                .read_only();
        } else {
            ui.text_input(&mut self.text).w_fill().read_only();
        }
    }
}

struct Workbench {
    page: Page,
    session: Option<protected::Session>,
    domain: String,
    salt: String,
    size: usize,
    encoding: Encoding,
    input: Zeroizing<String>,
    roots: String,
    verify: bool,
    sha512: bool,
    out: Output,
}
impl Default for Workbench {
    fn default() -> Self {
        Self {
            page: Page::Key,
            session: None,
            domain: String::new(),
            salt: String::new(),
            size: 32,
            encoding: Encoding::Hex,
            input: Default::default(),
            roots: String::new(),
            verify: false,
            sha512: false,
            out: Output::default(),
        }
    }
}
impl Workbench {
    fn unlock(&mut self, ui: &mut Ui<'_>, label: &str) {
        if ui.button(label).clicked() {
            match protected::Session::new(self.page == Page::Key) {
                Ok(session) => {
                    self.session = Some(session);
                    self.out.clear();
                }
                Err(e) => self.out.set(Err(e)),
            }
        }
    }
    fn edit_secret(&mut self, ui: &mut Ui<'_>, key: bool) {
        if let Some(session) = &mut self.session {
            match session.edit(ui, key) {
                Ok(true) => self.out.clear(),
                Ok(false) => (),
                Err(e) => {
                    self.session = None;
                    self.out.set(Err(e));
                }
            }
        }
    }
    fn key(&mut self, ui: &mut Ui<'_>) {
        if self.session.is_some() {
            ui.text("主密钥 · 32 字节");
            self.edit_secret(ui, true);
        } else {
            ui.text("公开样例使用固定主密钥 00…1f。");
            self.unlock(ui, "输入真实主密钥");
        }
        ui.text("派生域");
        if ui
            .text_input(&mut self.domain)
            .placeholder("infra/altasci_db_core/admin")
            .w_fill()
            .changed()
        {
            self.out.clear();
        }
        ui.text("Salt");
        if ui
            .text_input(&mut self.salt)
            .placeholder("留空使用协议默认值，或输入 hex:… / text:…")
            .w_fill()
            .changed()
        {
            self.out.clear();
        }
        self.output_options(ui);
        if ui
            .button(if self.session.is_some() {
                "派生子密钥"
            } else {
                "派生样例子密钥"
            })
            .primary()
            .clicked()
        {
            let result = if let Some(session) = &mut self.session {
                let result = session.derive(&self.domain, &self.salt, self.size, self.encoding);
                session.clear();
                result
            } else {
                crypto::derive(
                    crypto::DEMO,
                    &self.domain,
                    &self.salt,
                    self.size,
                    self.encoding,
                )
            };
            self.out.set_secret(result);
        }
    }
    fn output_options(&mut self, ui: &mut Ui<'_>) {
        ui.row().items_center().gap(10).children(|ui| {
            ui.text("长度");
            if ui
                .select(
                    &mut self.size,
                    &[(16, "16 字节"), (24, "24 字节"), (32, "32 字节")],
                )
                .changed()
            {
                self.out.clear();
            }
            ui.text("编码");
            if ui.select(&mut self.encoding, &ENCODINGS).changed() {
                self.out.clear();
            }
        });
    }
    fn password(&mut self, ui: &mut Ui<'_>) {
        if self.session.is_some() {
            ui.text("主口令");
            self.edit_secret(ui, false);
        } else {
            ui.text("公开样例使用固定口令 fixture。");
            self.unlock(ui, "输入真实口令");
        }
        ui.text("Salt · 16 字节 Hex，恢复口令时需使用相同值");
        if ui.text_input(&mut self.salt).w_fill().changed() {
            self.out.clear();
        }
        ui.row().gap(10).children(|ui| {
            if ui.button("生成 Salt").clicked() {
                match crypto::random(16, Encoding::Hex) {
                    Ok(s) => {
                        self.salt = s.expose().as_str().to_owned();
                        self.out.clear();
                    }
                    Err(e) => self.out.set(Err(e)),
                }
            }
            if ui
                .button(if self.session.is_some() {
                    "派生口令"
                } else {
                    "派生样例口令"
                })
                .primary()
                .clicked()
            {
                let result = if let Some(session) = &mut self.session {
                    let result = session.password(&self.salt);
                    session.clear();
                    result
                } else {
                    crypto::password("fixture", &self.salt)
                };
                self.out.set_secret(result);
            }
        });
    }
    fn certificate(&mut self, ui: &mut Ui<'_>) {
        if ui
            .select(
                &mut self.verify,
                &[(false, "查看详情与指纹"), (true, "验证证书链")],
            )
            .changed()
        {
            self.out.clear();
        }
        ui.text("证书 PEM · 目标证书在前，中间证书依次附后");
        if ui.textarea(&mut self.input).multiline(5).w_fill().changed() {
            self.out.clear();
        }
        if self.verify {
            ui.text("可信根证书 PEM · 仅验证链与有效期，不检查主机名或吊销状态");
            if ui.textarea(&mut self.roots).multiline(4).w_fill().changed() {
                self.out.clear();
            }
        }
        if ui
            .button(if self.verify {
                "验证证书链"
            } else {
                "读取证书"
            })
            .primary()
            .clicked()
        {
            self.out
                .set(crypto::certificate(&self.input, &self.roots, self.verify));
        }
    }
}

impl App for Workbench {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        #[cfg(target_os = "linux")]
        if self.session.is_some()
            && let Err(error) = memory::check_platform()
        {
            self.session = None;
            self.out.set(Err(error));
        }
        ui.row().fill().children(|ui| {
            let before = self.page;
            ui.column()
                .w(190)
                .h_fill()
                .bg_surface()
                .p(18)
                .gap(10)
                .children(|ui| {
                    ui.heading("AltasCI");
                    ui.text("密码学工具箱").muted();
                    ui.separator();
                    for (page, title, _) in PAGES {
                        let current = self.page == page;
                        ui.row().w_fill().gap(4).items_center().children(|ui| {
                            let theme = ui.theme();
                            let marker = if current { theme.accent } else { theme.surface };
                            ui.container(cpui::Style::default().w(3).h(20).rounded(2).bg(marker));
                            let item = ui.sidebar_item(&mut self.page, page, title);
                            if current {
                                item.badge("当前");
                            }
                        });
                    }
                });
            if self.page != before {
                ui.request_repaint();
                *self = Self {
                    page: self.page,
                    ..Default::default()
                };
            }
            let page = self.page;
            ui.key(page, |ui| {
                ui.scroll().fill().p(28).gap(16).children(|ui| {
                    let (_, title, description) =
                        PAGES.iter().find(|(p, _, _)| *p == page).unwrap();
                    ui.heading(title);
                    ui.text(description).muted();
                    ui.card().w_fill().p(20).gap(12).children(|ui| match page {
                        Page::Key => self.key(ui),
                        Page::Password => self.password(ui),
                        Page::Digest => {
                            if ui
                                .select(&mut self.sha512, &[(false, "SHA-256"), (true, "SHA-512")])
                                .changed()
                            {
                                self.out.clear();
                            }
                            ui.text("文本（包括空格和换行）");
                            if ui.textarea(&mut self.input).multiline(5).w_fill().changed() {
                                self.out.clear();
                            }
                            if ui.button("计算摘要").primary().clicked() {
                                self.out.set(crypto::digest(&self.input, self.sha512));
                            }
                        }
                        Page::Random => {
                            self.output_options(ui);
                            if self.session.is_none() {
                                self.unlock(ui, "用于秘密密钥");
                            }
                            let label = if self.session.is_some() {
                                "生成随机密钥"
                            } else {
                                "生成公开 Salt"
                            };
                            if ui.button(label).primary().clicked() {
                                let result = match &mut self.session {
                                    Some(session) => session.random(self.size, self.encoding),
                                    None => crypto::random(self.size, self.encoding),
                                };
                                self.out.set_secret(result);
                            }
                        }
                        Page::Cert => self.certificate(ui),
                    });
                    self.out.show(ui, page == Page::Cert && !self.verify);
                })
            });
        });
    }
}
fn main() -> std::result::Result<(), cpui::Error> {
    cpui::run(
        Options::new("AltasCI · 密码学工具箱")
            .size(960, 720)
            .min_size(760, 520),
        Workbench::default(),
    )
}
