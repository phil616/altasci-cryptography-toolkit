# AltasCI 密码学工具箱

面向 Linux 和 Windows 的本地桌面应用。界面使用 CPUI。公开样例、摘要、证书链验证及 Linux 派生使用 OpenSSL。Windows 真实密钥模式使用 RustCrypto 的 HKDF、PBKDF2 和 Windows 系统随机数生成器。应用直接调用库 API，运行时无需执行 shell 命令。

## 构建与启动

在本目录执行以下命令。已验证的工具链为 Rust 1.94 和 Cargo，依赖版本由 Cargo.lock 固定。

```sh
cargo build --release --locked
cargo run --release --locked
cargo test --locked
```

- **Linux x86-64**　构建需要 C 编译工具链、pkg-config、OpenSSL 3 开发头文件和 Fontconfig 开发包。Ubuntu 可安装 `build-essential pkg-config libssl-dev libfontconfig1-dev`。运行文件为 `target/release/toolkit`，需要图形会话、中文字体和系统 libcrypto。
- **Windows x64**　本机 MSVC 构建需要 Rust、Visual Studio C++ Build Tools、Windows SDK、Perl 和 nmake。请在 x64 Developer Command Prompt 中执行上述命令。OpenSSL 由 Cargo 从锁定的源码构建并静态链接，默认输出为 `target\release\toolkit.exe`。最终用户无需安装 OpenSSL 或配置其 PATH。
- **从 Linux 构建 Windows 版**　准备 MinGW-w64 x86-64 工具链、Perl、make，然后执行下列命令。产物位于 `target/x86_64-pc-windows-gnu/release/toolkit.exe`。

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu
```

## 工具

| 页面 | 输入与结果 |
| --- | --- |
| 子密钥派生 | 32 字节主密钥、派生域、可选 Salt。支持原脚本的五种主密钥编码、16/24/32 字节长度、Hex/Base64/冒号 Hex 输出。 |
| 口令派生 | UTF-8 主口令和 16 字节 Hex Salt。固定使用 PBKDF2-HMAC-SHA256、600,000 次迭代，输出 32 字节的标准 Base64。可在界面生成 Salt，恢复时需重用同一值。 |
| 文本摘要 | 计算输入文本的 SHA-256 或 SHA-512。空文本也可计算，空格和换行参与摘要。 |
| 随机字节 | 可生成公开 Salt，或进入受保护模式生成随机密钥。支持三种长度和三种编码。 |
| X.509 证书 | 粘贴 PEM 后查看证书字段及 SHA-256 指纹。验证时依次粘贴目标证书和中间证书，在独立输入框中指定可信根。验证依据当前时间与所给信任锚，主机名匹配和吊销查询不在该操作范围内。 |

### 恢复旧子密钥

域按 UTF-8 原样处理，允许 1–128 字节，禁止 ASCII 控制字符。工具自动附加协议前缀 `AltasCI/HKDF/v1/domain/`。Salt 留空使用 `AltasCI/HKDF-SHA256/default-salt/v1`，也可输入 `hex:…` 或 `text:…` 指定 1–256 字节。历史域的大小写、空格和 Salt 类型均影响结果。

首次试用可在“子密钥派生”页输入域 `infra/altasci_db_core/admin`，其余保持默认，点击“派生样例子密钥”。固定公开主密钥为从 00 到 1f 的连续 32 字节，预期 Hex 结果如下。

```text
03e089608e52302c81987976849f30fe1a60bb874fe902ac318a04b1399e2665
```

原始终端入口仍是本目录中的 [altasci-hkdf.sh](altasci-hkdf.sh)。

## 真实密钥与权限

真实主密钥和主口令的输入框只在平台检查成功后开放。一般工具和公开样例可以普通账户启动。应用不修改系统换页设置，不自动提权。

| 平台 | 受保护模式的条件 |
| --- | --- |
| Linux | 检查 /proc/swaps 无活动设备，禁用本进程转储，使用 mlock 锁住原始密钥缓冲区并标记 MADV_DONTDUMP。普通账户只需有足够的小额 memlock 配额，可用 ulimit -l 查看。 |
| Windows x64 | 支持开启分页文件。输入区优先使用 AWE 物理页，账户未获授“锁定内存页”权利或 AWE 分配失败时自动尝试 VirtualLock。解码、派生结果缓冲区及专用计算栈使用 VirtualLock。锁页失败会显示错误，真实操作仅在所需锁页成功后执行。 |

### Windows 开启分页文件时的操作

1. 在“子密钥派生”或“口令派生”中点击真实输入按钮。面板显示实际使用的 AWE 或 VirtualLock，以及输入字符数。两种路径均可在分页开启时使用。
2. 点击屏幕字符键输入，可切换数字、小写、大写和符号。主密钥支持 Hex、带 0x 前缀的 Hex、冒号 Hex、Base64 和 Python bytes。口令可以逐字符输入；对于中文等非 ASCII 口令，勾选“按 UTF-8 的 Hex 输入”，例如“中”输入 `e4b8ad`。切换该选项会清空旧输入。
3. 提交后输入区会被擦除；更改参数、切换工具或清除结果会释放旧结果。结果默认仅保留锁页中的原始字节。主动显示或复制时才编码成明文；之后桌面、辅助功能和系统剪贴板可能各自保留副本。

Windows 的真实输入使用屏幕字符键，避免让普通文本框、粘贴或 IME 组合字符串持有完整主密钥。受保护的 HKDF 和 PBKDF2 在 128 KiB 的锁页计算栈上执行，临时栈在调用结束后擦除。“用于秘密密钥”使用 Windows CNG 直接写入锁页结果缓冲区。应用的防换页措施覆盖这些应用内工作区；休眠镜像、系统转储、屏幕捕获和显式导出另有各自的系统策略。

普通 Windows 用户可使用 VirtualLock 路径。如工作站已授予 `SeLockMemoryPrivilege`，程序仅在申请 AWE 页期间临时启用当前线程的相应权限。运行 `cargo test --release --locked` 可核对 Windows 派生兼容性；在具备该权限的原生 Windows 主机上可另行执行 `cargo test --release --locked native_awe_mapping -- --ignored` 验证 AWE 分配、映射和释放。

## 第三方组件

CPUI 使用 Apache-2.0。Windows 内嵌的 OpenSSL 源码版本见 Cargo.lock 中的 openssl-src。其余依赖通过 Cargo 获取，未将上游项目源码复制进本项目。CPUI 的版权声明和 Apache 许可文本位于 [licenses](licenses/)。

发布二进制时，应随包提供针对实际构建目标的依赖许可文本与版权声明，并包含 Windows 静态链接的 OpenSSL 的声明。可用 cargo tree --locked --target 指定目标检查依赖闭包。上游资料见 [CPUI](https://github.com/DEEIX-AI/cpui)、[rust-openssl](https://github.com/sfackler/rust-openssl)、[OpenSSL](https://github.com/openssl/openssl)、[AWE](https://learn.microsoft.com/en-us/windows/win32/memory/address-windowing-extensions) 和 [VirtualLock](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock)。
