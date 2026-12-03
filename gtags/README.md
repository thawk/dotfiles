GNU GLOBAL（gtags）环境变量与 .globalrc 配置

`env.sh` 设置：

- `LESSGLOBALTAGS=global`：让 `less -t <tag>` 通过 GLOBAL 的 tag 数据库查找
- `GTAGSFORCECPP=`：清空该变量，使用默认的解析行为

`requirements.sh` 在找不到 `gtags` 命令时禁用本模块。

`.globalrc.symlink` 链接为 `~/.globalrc`，提供 native、ctags、universal-ctags、pygments 等 parser 配置。

常用查找：

```sh
less -t tag          # 查找定义（GTAGS）
less -TGRTAGS -t tag # 查找引用
```

在 less 中用 `t`/`T` 在前后定义间跳转，按 `v` 在编辑器中打开当前位置。
