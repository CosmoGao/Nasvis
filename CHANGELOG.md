# 变更记录

## v0.1.0

- 新增治理 Skill `nasvis-ops` 和[操作手册](https://github.com/CosmoGao/Nasvis/tree/main/methodology)，覆盖事实核查、风险分级、凭据隔离和变更复核。
- 提供 MoviePilot v3、QNAP、Proxmox VE、Portainer 的独立 CLI，支持只读查询、离线预览和分级授权操作。
- 接入需另行部署的 Rollbook v0.15.0+ 和 115Deck v0.3.0+，支持资产查询和提案、任务查询和受控触发。
- 提供七个独立 ZIP、本地批量安装套件和 `SHA256SUMS`。运行时仅需 Python 3.9+ 标准库。安装及预检方法见 [README](README.md)。
