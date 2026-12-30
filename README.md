# ruleset

个人维护的 Shadowrocket 静态分流规则集，目录结构与 `.list` 文件头规范对齐 [SynlenceLab/SynlenceRule](https://github.com/SynlenceLab/SynlenceRule)。

规则文件不包含策略字段（如 `DIRECT` / `PROXY`），可在 Shadowrocket 配置中通过 `RULE-SET` 按需绑定策略。

## 目录结构

```text
.
├── Rules/
│   ├── DingTalk/
│   │   └── DingTalk.list
│   └── GaoDe/
│       └── GaoDe.list
├── scripts/
│   └── check_rules.py
├── LICENSE
└── README.md
```

## 规则索引

| 服务 | 说明 | 条数 | Raw 直链 |
| --- | --- | ---: | --- |
| GaoDe | 高德导航 / 高德地图 | 11 | `https://raw.githubusercontent.com/Immortal/ruleset/main/Rules/GaoDe/GaoDe.list` |
| DingTalk | 钉钉 | 14 | `https://raw.githubusercontent.com/Immortal/ruleset/main/Rules/DingTalk/DingTalk.list` |

## Shadowrocket 使用示例

在配置文件的 `[Rule]` 段中添加：

```ini
RULE-SET,https://raw.githubusercontent.com/Immortal/ruleset/main/Rules/GaoDe/GaoDe.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Immortal/ruleset/main/Rules/DingTalk/DingTalk.list,DIRECT
```

## 本地维护

仓库内置零依赖校验与整理脚本 `scripts/check_rules.py`（仅使用 Python 3 标准库）：

```bash
# 校验全部规则文件（语法、去重、排序、头部计数与目录一致性）
python3 scripts/check_rules.py

# 自动去重、规范排序并重算头部计数（仅在规则内容变更时更新 # UPDATED）
python3 scripts/check_rules.py --fix

# 强制刷新 # UPDATED 日期为今天
python3 scripts/check_rules.py --fix --touch-date
```

新增服务规则时，按 `Rules/<Name>/<Name>.list` 创建文件，并在文件头包含 `# NAME: <Name>`。

## 推送到 GitHub

在 GitHub 新建名为 `ruleset` 的仓库后执行：

```bash
git remote add origin https://github.com/Immortal/ruleset.git
git push -u origin main
```

## 许可证

[MIT](LICENSE)
