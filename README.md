# qq-cleaner

Linux QQ NT（Flatpak / 原生）本地数据库解密与**指定群聊过期媒体**安全清理工具。

- **纯 Python 解密 SQLCipher 4**：内置 QQ NT 1024 字节自定义头剥离 + PBKDF2-HMAC-SHA512 / HMAC-SHA1 / AES-256-CBC 逐页解密（仅依赖系统自带 Python 3.11+ 和 `cryptography`，无需安装 `sqlcipher`）。
- **只读内存密钥提取**：直接从运行中的 QQ 进程内存提取并数学校验数据库密钥，无需重启 QQ、无需 Frida、不修改任何 QQ 程序文件。同一账号只需提取一次。
- **跨会话共享保护**：解析 `group_msg_table`、`c2c_msg_table` 以及引用回复/合并转发，凡是被其他群、私聊或近期消息共同引用的媒体一律跳过保护。
- **两段式可恢复隔离**：默认仅预览；执行 `--isolate` 时使用 Linux `renameat2(RENAME_NOREPLACE)` 原子移入同文件系统隔离区，确认无误后再 `purge` 永久释放磁盘空间，随时可 `restore` 恢复。

## 快速开始

```bash
cd ~/Projects/qq-cleaner

# 1. 查看本地 QQ 媒体与数据库占用
./qq-cleaner inventory

# 2. 保持 QQ 登录运行，一次性提取并保存本地数据库密钥（只读内存，保存权限 0600）
sudo ./qq-cleaner extract-key

# 3. 解密 nt_msg.db 并查看各群本地媒体占用排行与可清理空间（默认统计超过 90 天）
./qq-cleaner groups --days 90 --top 30

# 4. 预览清理指定群聊超过 90 天的媒体（支持一次指定多个群，逗号分隔或多个 -g）
./qq-cleaner clean --group 123456 --days 90
./qq-cleaner clean -g 123456,789012 --days 180 --details
```

## 白名单配置文件与一键清理非白名单群

配置文件默认位于 `~/.config/qq-cleaner/config.toml`（也支持 `--config` 指定路径，或当前目录 `config.toml`）：

```bash
# 初始化配置文件模板
./qq-cleaner config init

# 用命令把要保护的群加入白名单（会自动把群名称写成注释）
./qq-cleaner config protect 123456789 987654321

# 查看当前配置与白名单
./qq-cleaner config show

# 预览清理【除白名单外的所有群聊】超过保留期的媒体
./qq-cleaner clean --all --days 90

# 退出 QQ 后，隔离清理除白名单外的所有群聊（也可追加 -x 临时额外排除某个群）
./qq-cleaner clean --all --days 90 --isolate
```

配置文件示例（可直接手动编辑，支持 `#` 注释）：

```toml
default_days = 90
default_mode = "all"

protected_groups = [
    "123456789",  # 家人群
    "987654321",  # 工作群
]
```

> 安全保护：在未创建白名单配置文件前直接运行 `clean --all` 会自动拒绝（除非显式追加 `--allow-empty-whitelist`）；若某个文件同时被白名单群或私聊引用，也会自动跳过不清理。

## 安全隔离、恢复与永久删除

确认预览无误后，**先从系统托盘完全退出 QQ**，再执行隔离：

```bash
# 将候选文件原子移入隔离区（不立即释放空间，可重新打开 QQ 检查历史记录）
./qq-cleaner clean --group 123456 --days 90 --isolate

# 查看当前隔离批次
./qq-cleaner batches

# 确认无误后（需再次退出 QQ），永久删除释放空间
./qq-cleaner purge <批次号>

# 或无损恢复到原目录（绝不覆盖 QQ 新生成的同名文件）
./qq-cleaner restore <批次号>
```

## 常用选项

- `--mode all|thumb|ori`：控制清理范围（默认 `all` 同时包含原件与缩略图；`thumb` 仅清理缩略图；`ori` 仅清理原件）。
- `--refresh`：强制重新解密 `nt_msg.db`（通常在退出 QQ 合并 WAL 后使用）。
- `--no-hmac`：解密 1GB+ 数据库时跳过逐页 HMAC 校验以提速（第 1 页仍强制校验）。
- `./qq-cleaner set-key <密钥>`：如果你已通过其他方式拿到 16 位口令或 64 位十六进制原始密钥，可直接手动校验保存。

## 注意事项

- 工具只操作 `nt_data/Pic`、`nt_data/Emoji/emoji-recv`、`nt_data/Video` 下的按月媒体文件，**绝不修改**原始加密数据库 `nt_msg.db`、接收文件 `File`、语音 `Ptt` 或个人收藏表情。
- 明文缓存数据库保存在 `~/.cache/qq-cleaner/<账号>/`（权限 `0600`），密钥保存在 `~/.local/share/qq-cleaner/keys/<账号>.json`（权限 `0600`）。

## 运行测试

```bash
python3 -B -m unittest discover -s tests -v
```
