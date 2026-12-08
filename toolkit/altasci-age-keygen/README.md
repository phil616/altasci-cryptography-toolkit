# AltasCI Age PQC Key Generator

独立 Go CLI：交互输入 24 个英文 BIP-39 助记词（不回显），在当前目录创建新的 `age-keys/`，生成 `private.key` 与 `public.key`。无需 sseed、Python 或 age CLI 作为运行依赖，无网络访问。Linux / Windows；只支持已有根手册约定的空 BIP-39 passphrase。

## 下载（推荐，无需安装 Go）

- [GitHub Actions](https://github.com/phil616/altasci-cryptography-toolkit/actions/workflows/age-keygen.yml)：main 相关提交或手动 Run workflow 后，在成功运行的 Artifacts 中下载 `altasci-age-keygen-binaries` 并解压。
- [GitHub Releases](https://github.com/phil616/altasci-cryptography-toolkit/releases)：推送新的版本 Tag 后，与 Rust Toolkit 一同发布独立二进制。

| 平台 | 文件 |
| --- | --- |
| Linux x86-64 | altasci-age-keygen-linux-amd64 |
| Linux ARM64 | altasci-age-keygen-linux-arm64 |
| Windows x86-64 | altasci-age-keygen-windows-amd64.exe |
| Windows ARM64 | altasci-age-keygen-windows-arm64.exe |

Linux 下载后在可信目录校验并运行，例如：

```sh
grep '  altasci-age-keygen-linux-amd64
需要 Go 1.27.0 或满足模块依赖的更新版本。首次联网获取依赖并启用默认 Go checksum database（不要关闭 GOSUMDB）；保留生成的 go.sum 供后续复现。CI 单独上传 age-keygen-module-metadata，供维护者审查并提交尚未纳入版本控制的依赖锁定文件。锁定文件纳入后，构建脚本拒绝 go mod tidy 造成的漂移。

```sh
cd toolkit/altasci-age-keygen
go mod tidy
go test ./...
CGO_ENABLED=0 go build -trimpath -o altasci-age-keygen .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o altasci-age-keygen.exe .
```

Windows PowerShell 本机构建可执行 `go build -trimpath -o altasci-age-keygen.exe .`。

## 使用及恢复

在受控、可信的离线加密工作目录执行编译好的程序，输入原有 24 个助记词即可。重复恢复请使用新的工作目录，不会覆盖已有 age-keys。私钥无需另外记忆参数，但应保存本协议版本、公开公钥及已验证的恢复程序。

```text
age-keys/
  private.key
  public.key
```

如安装 age v1.4.0，可验证：`age-keygen -y age-keys/private.key` 应与 public.key 相同。使用 `age -R age-keys/public.key -o test.age test.txt` 加密，再用 `age -d -i age-keys/private.key -o recovered.txt test.age` 解密。

## 固定协议（不得在同一版本中变更）

- Scheme: AltasCI/age-pqc/bip85-standard-v1/index-101
- BIP-39: 24 个英文词，校验和验证，空 passphrase
- BIP-85 HEX: m/83696968'/128169'/32'/101'，HMAC-SHA512 前 32 字节
- Bech32（不是 Bech32m），HRP: AGE-SECRET-KEY-PQ-
- 官方 age v1.4.0 HybridIdentity，ML-KEM-768 + X25519
- 原 AES 派生 index 100 保持不变。正式使用前确认 index 101 未被其他业务占用。

公开测试向量：23 个 abandon + art，仅供测试，永远不要用于真实加密。
派生种子及标准 age 私钥已固定在 main_test.go；测试还覆盖恢复、无效助记词、加解密、输出文件与拒绝覆盖。

## 安全边界

禁止将生产助记词或密钥提交 Git、传入命令行参数、日志、CI 或第三方网站。程序只输出最终密钥文件，不将中间种子落盘；Linux 目录 0700、文件 0600；Windows 使用仅当前用户有权限的受保护 DACL，须使用支持 ACL 的 NTFS 等文件系统和可信父目录。不要在共享/同步目录中操作。

Go 不能保证彻底擦除所有秘密副本；必须管理 swap/pagefile、休眠、转储、终端记录、快照与管理员访问。私钥未加密；同一根助记词泄露会同时危及 AES 和 age 密钥。BIP-32 中间密钥/扩展公钥不得公开，最终 age 使用 PQC 不代表 BIP-85 派生链获得正式后量子认证。根助记词若非高熵随机生成，不应投入生产。

参考：[根密钥手册](../../docs/AltasCI根密钥生成手册.md)、[BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki)、[age](https://c2sp.org/age)。
 SHA256SUMS | sha256sum -c -
chmod +x altasci-age-keygen-linux-amd64
./altasci-age-keygen-linux-amd64
```

Windows PowerShell 可使用 `Get-FileHash -Algorithm SHA256 .\altasci-age-keygen-windows-amd64.exe`，将结果与 SHA256SUMS 中对应行比较，再执行该程序。校验文件用于完整性检查，不是独立发布者签名。Actions ZIP 中包含四个二进制、SHA256SUMS 和许可证归档；Release 的 SHA256SUMS 同时覆盖原 Rust Toolkit。

## 构建（开发者可选）

需要 Go 1.27.0 或满足模块依赖的更新版本。首次联网获取依赖并启用默认 Go checksum database（不要关闭 GOSUMDB）；保留生成的 go.sum 供后续复现。

```sh
cd toolkit/altasci-age-keygen
go mod tidy
go test ./...
CGO_ENABLED=0 go build -trimpath -o altasci-age-keygen .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o altasci-age-keygen.exe .
```

Windows PowerShell 本机构建可执行 `go build -trimpath -o altasci-age-keygen.exe .`。

## 使用及恢复

在受控、可信的离线加密工作目录执行编译好的程序，输入原有 24 个助记词即可。重复恢复请使用新的工作目录，不会覆盖已有 age-keys。私钥无需另外记忆参数，但应保存本协议版本、公开公钥及已验证的恢复程序。

```text
age-keys/
  private.key
  public.key
```

如安装 age v1.4.0，可验证：`age-keygen -y age-keys/private.key` 应与 public.key 相同。使用 `age -R age-keys/public.key -o test.age test.txt` 加密，再用 `age -d -i age-keys/private.key -o recovered.txt test.age` 解密。

## 固定协议（不得在同一版本中变更）

- Scheme: AltasCI/age-pqc/bip85-standard-v1/index-101
- BIP-39: 24 个英文词，校验和验证，空 passphrase
- BIP-85 HEX: m/83696968'/128169'/32'/101'，HMAC-SHA512 前 32 字节
- Bech32（不是 Bech32m），HRP: AGE-SECRET-KEY-PQ-
- 官方 age v1.4.0 HybridIdentity，ML-KEM-768 + X25519
- 原 AES 派生 index 100 保持不变。正式使用前确认 index 101 未被其他业务占用。

公开测试向量：23 个 abandon + art，仅供测试，永远不要用于真实加密。
派生种子及标准 age 私钥已固定在 main_test.go；测试还覆盖恢复、无效助记词、加解密、输出文件与拒绝覆盖。

## 安全边界

禁止将生产助记词或密钥提交 Git、传入命令行参数、日志、CI 或第三方网站。程序只输出最终密钥文件，不将中间种子落盘；Linux 目录 0700、文件 0600；Windows 使用仅当前用户有权限的受保护 DACL，须使用支持 ACL 的 NTFS 等文件系统和可信父目录。不要在共享/同步目录中操作。

Go 不能保证彻底擦除所有秘密副本；必须管理 swap/pagefile、休眠、转储、终端记录、快照与管理员访问。私钥未加密；同一根助记词泄露会同时危及 AES 和 age 密钥。BIP-32 中间密钥/扩展公钥不得公开，最终 age 使用 PQC 不代表 BIP-85 派生链获得正式后量子认证。根助记词若非高熵随机生成，不应投入生产。

参考：[根密钥手册](../../docs/AltasCI根密钥生成手册.md)、[BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki)、[age](https://c2sp.org/age)。
