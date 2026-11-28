# 项目说明

dotfiles 仓库，通过 bootstrap.sh 把 `*.symlink` 文件符号链接到 `$HOME` 对应位置。
`links.txt`（仓库根目录）和 `~/.cache/dotfiles/links.txt` 记录已链接的文件清单。

## 符号链接机制（bootstrap.sh）

- 只链接 `*.symlink` 文件（`find -H ... -name '*.symlink'`），**不链接目录**。
- `create_symlinks`：目标路径为 `$TARGET/${link#*/}`，去掉 `.symlink` 后缀，例如
  `tmux/.tmux/tmux-plugins.conf.symlink` -> `~/.tmux/tmux-plugins.conf`。
- 若目标已存在但不是指向仓库的链接，会交互询问 skip/overwrite/backup。

## subtrees.txt（git subtree 管理）

格式为每行三列：`prefix url branch`，例如：
`fasd/src https://github.com/clvv/fasd.git master`

- `bootstrap.sh -u|update` 会遍历 subtrees.txt，对每行执行
  `git subtree pull --squash --prefix ${prefix} ${url} ${branch}`。
- `#` 开头的行被忽略。
- 新增 subtree 时用 `git subtree add --squash --prefix <prefix> <url> <branch>`，
  并在 subtrees.txt 追加对应行，方便后续统一更新。

## tmux 结构

- `tmux/.tmux.conf.symlink` 和 `tmux/.tmux/*.symlink` 链接到 `~/.tmux.conf` 和 `~/.tmux/`。
- `~/.tmux` 是真实目录（不是符号链接），内含指向 `tmux/.tmux/*.symlink` 的链接，
  以及真实目录 `~/.tmux/plugins/`（tpm 安装插件的位置）。
- `~/.tmux.conf` 中按版本号用 `version-cmp.sh ge/lt` 判断后 source
  `~/.tmux/tmux-plugins.conf`（>= 1.9）或 `~/.tmux/tmux-fallback.conf`（< 1.9）。

### tmux 插件（tmux-plugins.conf.symlink）

- `TMUX_PLUGIN_MANAGER_PATH` 默认 `$HOME/.tmux/plugins/`，插件通过 tpm 安装。
- 启用中的插件：
  - `tmux-plugins/tpm`（loader，文件末尾 `run '~/.tmux/plugins/tpm/tpm'`）
  - `tmux-plugins/tmux-sensible`
  - `christoomey/vim-tmux-navigator`
  - `tmux-plugins/tmux-prefix-highlight`
  - `tmux-plugins/tmux-yank`
  - `tmux-plugins/tmux-sessionist`
  - `tmux-plugins/tmux-pain-control`
  - `tmux-plugins/tmux-cpu`
  - `tmux-plugins/tmux-fpp`（条件：`type fpp` 存在时）
  - `tmux-plugins/tmux-logging`
- conf 中注释掉（当前不启用）的插件：tmux-copycat、tmux-resurrect、tmux-continuum、tmux-open。
- 插件 URL 规则：`tmux-plugins/xxx` -> `https://github.com/tmux-plugins/xxx.git`，
  `christoomey/vim-tmux-navigator` -> `https://github.com/christoomey/vim-tmux-navigator.git`。

## 环境生成机制（stage0/1/2）

本机 shell 环境（PATH、环境变量、补全、符号链接）由本仓库生成，不是手写在 `.zshrc` 里的。
排查“某个变量/命令从哪来”时先看这里，不要一上来就 grep 整个仓库（仓库里有大量无关子模块，搜索很慢）。

### 入口与生成物

- 生成目录：`${XDG_CACHE_HOME:-$HOME/.cache}/dotfiles`，即 `DOTFILES_LOCAL`
- 生成脚本：`~/.dotfiles/bootstrap.sh`
  - `-d` dry-run（只打印改动）
  - `-l` 列出模块
  - `-t <dir>` 指定安装目标，默认 `$HOME`
- 加载顺序：
  - zsh：`~/.zshrc` 依次 source `stage0.zsh`（仅 SHLVL=1）、`stage1.zsh`、`stage2.zsh`（在 `compinit` 之后）
  - bash：`~/.bashrc` 依次 source `stage0.bash`、`stage1.bash`、`stage2.bash`
- 每个生成脚本中，每段内容前都有 `# Script <原始文件路径>` 注释，可直接定位来源。

### 模块结构与 stage 的对应关系

`~/.dotfiles/<模块名>/` 是一个模块，**文件名决定生成到哪个 stage**：

| 文件 | 去处 |
| --- | --- |
| `top_sh.*` | stage0 |
| `path.*` | stage1（set paths） |
| `env.*` | stage1（set environments） |
| `completion.*` | stage2（completion scripts） |
| 其他 `*.sh` / `*.<shell>` | stage2（others） |
| `requirements.sh`、`bootstrap.sh` | 不参与生成（前者用于判断是否启用，后者在启用时执行） |

另外：

- `bin/` 目录会**追加**到 `PATH`
- `zsh-completion/` 目录会加入 `fpath`
- `*.symlink` 或 `*.symlink-$DOTFILES_ENV` 会链接到 `$HOME`（去掉 `.symlink*` 后缀），记录在 `DOTFILES_LOCAL/links.txt`；`links_local.txt` 同理但来自 `DOTFILES_LOCAL`

### 启用 / 禁用模块

- bootstrap 每次都会遍历 `~/.dotfiles/*`，`DOTFILES_LOCAL/enabled.txt` 只是**记录**，不是开关：
  **把 enabled.txt 里的某行注释掉并不会禁用该模块。**
- 真正的禁用方式（任选其一）：
  1. 在模块目录放 `disabled`（本地生效，已被 `.gitignore` 忽略）
  2. 放 `disabled.global`（会提交，团队生效）
  3. 让模块的 `requirements.sh` 返回非 0（例如卸载掉对应工具）
- 改完模块后重跑 `~/.dotfiles/bootstrap.sh`，会重建 `stage*.{zsh,bash}`、`enabled.txt`、符号链接，并删除 `~/.zcompdump`。
- 不要直接编辑 `~/.cache/dotfiles/stage*.zsh`：下次 bootstrap 会被覆盖，应改 `~/.dotfiles/<模块>/` 下的源文件。

## 模块描述与 `bootstrap.sh -l`

- 每个模块的 `README.md` **第一个非空行**是一句话描述，用普通正文（不要写成 `#` 标题），空一行后再写正文或分节标题。解析时兼容旧的 `# 描述` 写法（会去掉前导 `# `），多级标题（`## ...`）不作为描述。
- `bootstrap.sh -l` 输出 `状态 + 模块名 + 描述`：
  - `●` 启用、`○` 禁用、`?` 未记录（目录存在但不在 enabled.txt 中）
  - 状态来自 `DOTFILES_LOCAL/enabled.txt` 快照（上次 bootstrap 的结果），**不是实时检查**；想刷新状态就重跑 bootstrap
- `bootstrap.sh -l --missing`（或单独 `--missing`）只列出缺描述的模块。
- 新增模块时记得写 README 首行，否则 `-l` 里显示 `(无描述)`。

## 典型排查步骤

1. 看 `~/.cache/dotfiles/stage1.zsh` / `stage2.zsh` 里有没有目标变量或命令（按 `# Script` 注释找来源）
2. 有 → 改对应的 `~/.dotfiles/<模块>/env.sh` 等源文件
3. 没有 → 再考虑 `.zshrc.local`、`~/.localrc`、launchd（`launchctl getenv`）或父进程继承

## 同步到新机器后：调整 ~/.agents/AGENTS.md

`~/.agents/AGENTS.md` 是全局规则文件，**不由本仓库管理**（本仓库只通过 `uv/.agents/uv.md.symlink` 提供 `~/.agents/uv.md`）。
把本仓库同步到新机器并运行过 `bootstrap.sh` 后，让大模型按下面清单调整 `~/.agents/AGENTS.md`：

1. 确认「环境配置」里的引用指向本文件：`test -f ~/.dotfiles/AGENTS.md`，路径写 `~/.dotfiles/AGENTS.md`。
2. 检查「Python」引用：`test -f ~/.agents/uv.md`（它是指向本仓库 `uv/.agents/uv.md.symlink` 的软链，需先跑过 bootstrap）。
3. 其他机器相关条目（代理变量、挂载盘、shell、工具路径）逐条确认，不适用的删掉或改写。
4. 保持全局文件精简：只写摘要 + `详见 <绝对路径>，需要时再读取`，细节留在本文件，不要复制内容。
5. 引用失效（文档被删/改名/路径变化）时修正或删除，不留悬空路径。

引用格式：

```
- <一句话场景或摘要>，详见 <绝对路径>，需要时再读取
```

