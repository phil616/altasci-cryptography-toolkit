# AltasCI后量子根密钥生成手册

**原理：** 使用现有 24 个英文 BIP-39 助记词作为统一根秘密，通过 BIP-85 确定性派生 32 字节的独立秘密种子，再由 `altasci-age-keygen` 生成 age 标准后量子公私钥（ML-KEM-768 + X25519）。相同的原始助记词与固定派生协议应恢复完全相同的公私钥。

本手册适用于可信的离线 Linux 工控机（如 embedserver）。已有原始 24 词助记词时，不需要重新生成助记词，不需要启动 Python 虚拟环境，也不需要运行 sseed 或手工转换 HEX。原 AES-256 根密钥的派生索引 100 保持不变。

## 1. 用途及派生参数

以下是密钥派生的固定登记参数：

| K | V |
| --- | --- |
| 用途 | age 文件、备份及归档加密 |
| 根秘密 | 已有 24 个英文 BIP-39 助记词 |
| Scheme | `AltasCI/age-pqc/bip85-standard-v1/index-101` |
| BIP-39 Passphrase | 无（空字符串） |
| BIP-85 应用 | HEX（128169） |
| 字节数 | `32` |
| 索引 | `101` |
| 完整路径 | `m/83696968'/128169'/32'/101'` |
| 私钥编码 | Bech32（非 Bech32m），HRP 为 `AGE-SECRET-KEY-PQ-` |
| 加密密钥类型 | ML-KEM-768 + X25519 |
| age recipient stanza | `mlkem768x25519` |
| 生成工具 | `altasci-age-keygen` |
| 初始发行版本 | `v0.2.0` |
| age 参考版本 | `v1.4.0` |

**重要：** 正式采用前确认索引 101 未用于其他业务。本工具的派生协议和索引均已固化，无须交互输入或修改。任何持有完整原始助记词的人均可恢复 AES 根密钥与本手册中的 age 私钥。派生路径不同不代表根秘密相互隔离。不得对外暴露 BIP-32 中间密钥或扩展公钥；age 使用后量子混合加密不代表整条根密钥派生链获得正式后量子安全认证。

工具：[AltasCI Cryptography Toolkit v0.2.0](https://github.com/phil616/altasci-cryptography-toolkit/releases/tag/v0.2.0) · [工具源码及说明](../toolkit/altasci-age-keygen/README.md) · [age v1.4.0](https://github.com/FiloSottile/age/releases/tag/v1.4.0)

## 2. 环境准备

### ① 获取并校验工具

在联网准备阶段，从上述固定版本 Release 获取 `altasci-age-keygen-linux-amd64` 及 `SHA256SUMS`（ARM64 工控机选择对应的 linux-arm64 文件）。工控机上的验证工具应包括 age、age-keygen、age-inspect，建议使用已验证的 age v1.4.0。生成密钥本身不依赖它们。

检查架构：

```bash
uname -m
```

`x86_64` 对应 amd64，`aarch64` 对应 arm64。以下以 embedserver 的 amd64 为例。在可信下载目录中执行：

```bash
(
    set -eu
    asset=altasci-age-keygen-linux-amd64

    awk -v f="$asset" '$2 == f {print}' SHA256SUMS > "$asset.sha256"
    [ "$(wc -l < "$asset.sha256")" -eq 1 ]
    sha256sum -c "$asset.sha256"
)
```

只有校验成功才继续使用。SHA-256 校验文件用于检测文件完整性，不是独立发布者签名；须从可信来源取得程序与校验清单并记录发行版本、提交和哈希。

将已验证的二进制与 age 工具通过受控介质转移至工控机。本手册沿用现有工具路径：

```bash
chmod 700 /root/python-venv/altasci-age-keygen-linux-amd64
/root/python-venv/altasci-age-keygen-linux-amd64 --version

age --version
command -v age-keygen age-inspect
```

密钥生成工具预期输出：

```text
AltasCI/age-pqc/bip85-standard-v1/index-101
```

`python-venv` 只是现有存放路径，工具为独立二进制，不需要激活 .venv。

### ② 建立离线操作环境

正式操作前断开外部网络，在可信的本地终端操作，禁止终端录屏、日志记录、剪贴板同步、自动云同步及不可信人员接触。不要通过 SSH、网页、命令参数、环境变量或管道输入生产助记词。

以下示例以 root 登录的工控机为例。工作目录必须位于已经确认的受控加密存储或适当的 RAM 文件系统内。若 /root 不满足要求，应先选择合适的存储位置并调整本手册路径，而不是直接执行命令。

```bash
findmnt -T /root
swapon --show
umask 077
ulimit -c 0
```

禁止不受保护的 swap、休眠及转储；即使使用 tmpfs 也必须管理交换空间。Go 无法保证彻底擦除所有秘密副本。建议先用非生产助记词完整演练一次，再进入正式生成流程。

## 3. 正式生成流程

### ① 建立私有工作目录

```bash
umask 077
mkdir -m 700 /root/age-pqc-root
cd /root/age-pqc-root
```

如果目录已存在，不要覆盖或删除历史密钥；确认现有内容后使用第 4 节验证，或选择新的私有工作目录进行恢复演练。

### ② 输入原有 24 词助记词并生成密钥

```bash
/root/python-venv/altasci-age-keygen-linux-amd64
```

程序交互提示：

```text
AltasCI Age PQC Key Generator
Enter 24 English BIP-39 words (hidden):
```

按照备份中的原始顺序输入 24 个小写英文单词，单词之间以空格分隔，然后回车。输入不回显。不要输入 BIP-39 Passphrase、SLIP-39 份额或原 AES 根密钥。本工具内部固定使用空 BIP-39 Passphrase，并验证助记词校验和。

成功时输出：

```text
ML-KEM-768 + X25519 keys created:
age-keys/private.key
age-keys/public.key
```

### ③ 检查输出与权限

```bash
ls -ld age-keys
ls -l age-keys/
stat -c '%a %U:%G %n' age-keys age-keys/private.key age-keys/public.key
```

| 文件 | 用途 | 保密要求 |
| --- | --- | --- |
| `age-keys/private.key` | age 后量子私钥，用于解密 | 严格保密；未加密存储 |
| `age-keys/public.key` | age 后量子公钥，用于加密 | 可以公开；应验证来源和完整性 |

Linux 下预期目录权限为 700，两个文件权限为 600。禁止将私钥打印至终端或上传至 Git、聊天工具及网络服务。公钥可复制到负责加密的业务机器；私钥和助记词应保留在受控离线环境中。

## 4. 密钥验证及加解密演练

以下命令在 /root/age-pqc-root 中执行，不输出私钥内容。若任何步骤失败，应停止并排查。

### ① 验证公私钥匹配

```bash
(
    set -euo pipefail
    cd /root/age-pqc-root
    age-keygen -y age-keys/private.key | cmp - age-keys/public.key
    echo "Key verification OK"
)
```

### ② 使用公钥加密测试文件

在新建的私有测试目录中执行，避免覆盖已有文件：

```bash
(
    set -euo pipefail
    umask 077
    cd /root/age-pqc-root
    testdir=$(mktemp -d ./test.XXXXXXXX)
    printf 'AltasCI PQC Test\n' > "$testdir/test.txt"

    age -R age-keys/public.key \
        -o "$testdir/test.txt.age" "$testdir/test.txt"

    age-inspect "$testdir/test.txt.age"

    age -d -i age-keys/private.key \
        -o "$testdir/decrypted.txt" "$testdir/test.txt.age"

    cmp "$testdir/test.txt" "$testdir/decrypted.txt"
    echo "PQC Test OK"
    printf 'Test directory: %s\n' "$testdir"
)
```

age-inspect 应包含：

```text
This file is encrypted to the following recipient types:
  - "mlkem768x25519"

This file uses post-quantum encryption.
```

只有加解密和文件比较均成功，才能确认密钥可用。age-inspect 的类型识别本身不能代替认证解密。

### ③ 保留验证记录

在可信台账中登记第 1 节的全部非秘密参数、工具版本及 SHA-256、可信公钥或其 SHA-256、测试密文及恢复演练结果。不记录助记词、私钥或中间种子。

```bash
sha256sum /root/age-pqc-root/age-keys/public.key
```

公钥文件的哈希可作为长期恢复时的身份核验记录；需保存原始公钥文件格式（包括换行）或约定规范化方式。

## 5. 从原始助记词恢复密钥

### ① 建立新的私有恢复目录

```bash
umask 077
mkdir -m 700 /root/age-pqc-recovery
cd /root/age-pqc-recovery

/root/python-venv/altasci-age-keygen-linux-amd64
```

再次输入与初次生成完全相同的 24 词助记词。本工具不会覆盖已有 age-keys 目录，恢复必须使用新目录。

### ② 验证恢复结果

如果原公私钥仍在受控工控机上：

```bash
(
    set -euo pipefail

    cmp /root/age-pqc-root/age-keys/private.key \
        /root/age-pqc-recovery/age-keys/private.key
    echo "Private Key Recovery OK"

    cmp /root/age-pqc-root/age-keys/public.key \
        /root/age-pqc-recovery/age-keys/public.key
    echo "Public Key Recovery OK"

    age-keygen -y /root/age-pqc-recovery/age-keys/private.key \
        | cmp - /root/age-pqc-recovery/age-keys/public.key
    echo "Key verification OK"
)
```

如果原私钥已丢失，将恢复得到的 public.key 与可信历史公钥或登记的公钥 SHA-256 比较，并使用恢复私钥对历史测试密文完成认证解密。若公钥不一致或认证解密失败，不得替换生产密钥。

### ③ 从 SLIP-39 份额恢复（可选）

若仅持有 SLIP-39 份额而不是原始 24 词助记词，应先按《[AltasCI根密钥生成手册](./AltasCI根密钥生成手册.md)》恢复并验证原始英文 BIP-39 助记词，再在离线终端输入本工具。不要将 SLIP-39 份额直接输入本工具；SLIP-39 Passphrase 与 BIP-39 Passphrase 是不同参数。

## 6. 实际使用

公钥持有者可加密文件，无须掌握根秘密或私钥：

```bash
age -R public.key -o archive.tar.gz.age archive.tar.gz
age-inspect archive.tar.gz.age
```

在持有私钥的可信环境中解密：

```bash
umask 077
age -d -i age-keys/private.key \
    -o archive.recovered.tar.gz archive.tar.gz.age
```

以上文件名仅为示例；正式使用前确认输出文件不存在。妥善保存密文及其版本、对应公钥记录。更换密钥不会自动保护旧密文，也不会让新密钥能够解密旧密文；如需轮换须制定重新加密或旧密钥保留计划。

## 7. 备份与清理

- 离线保管原始助记词，并按已有制度进行门限备份（可选）；不要为了本工具生成新的根助记词。
- 保留已验证的工具二进制、对应源码、依赖校验记录、发行版本与 SHA-256、历史公钥和测试密文。工具版本号或协议字符串本身不足以保证软件供应链完整性。
- 不再需要的恢复副本、测试明文和临时私钥，应在确认恢复成功、原始助记词及必要备份完好后，按受控存储的清理制度删除。不要误删正式密钥目录或历史密文。
- 普通删除或 shred 无法保证在 SSD、写时复制文件系统、虚拟化存储、快照及备份中彻底擦除秘密。优先采用受控加密存储、一次性加密工作区及适当的介质处置制度。

如果根助记词泄露，原 AES-256 根密钥、其业务派生凭据和 age 私钥均应视为可能泄露，启动整体密钥轮换与密文迁移流程。

## 8. 常见故障

### expected exactly 24 English BIP-39 words / invalid BIP-39 mnemonic or checksum

检查备份类型、词数、拼写和原始顺序。不要自行删改助记词，也不要把 SLIP-39 份额当作 BIP-39 助记词输入。通过校验和不代表恢复的是正确历史密钥。

### interactive terminal required

工具只接受真实交互终端。不要用 echo、管道、重定向、环境变量或命令行参数传入助记词。

### age-keys already exists

工具拒绝覆盖已有密钥。检查原目录后，选择新的私有恢复目录重新执行，不要为消除报错而删除历史私钥。

### age 无法识别 PQC 私钥或公钥

检查 age、age-keygen 与 age-inspect 的实际安装版本，使用支持该密钥类型的已验证版本（参考 v1.4.0）。不要将 PQC 私钥转换成传统 X25519 私钥作为兼容性解决办法。

### 恢复公钥与历史公钥不一致

检查原始助记词、空 Passphrase 约定、工具版本、Scheme 和固定派生路径。不得修改索引或重新生成助记词来修复历史密钥恢复问题。

参考标准：[BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)、[BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki)、[SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)、[age 格式规范](https://c2sp.org/age)。
