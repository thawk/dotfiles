#!/usr/bin/env bash
# check_lazyvim_font.sh

echo "=== LazyVim 特殊字符支持检查 ==="
echo "请观察以下字符是否显示为图标，而非方块、问号或空白。"
echo ""

# Unicode 码点（不含 \u 前缀），覆盖 LazyVim UI / nvim-web-devicons / mini.icons 常见图标
CODEPOINTS=(
  e700 e702 e703 e704 e70e e70f e710 e712 e713 e714
  e5ff e5fb e5fc e5fd e5fe e601
  e702 e703 e704 e706 e707 e708
  e5f0 e5f1 e5f2 e5f3 e5f4 e5f5
  e0b0 e0b2 e0b6 e0b8 e0a0 e0a2
)

# 拼成 echo -e 能识别的 \uXXXX 转义串
ESC=""
for cp in "${CODEPOINTS[@]}"; do
  ESC="${ESC}\\u${cp}  "
done
echo -e "$ESC"
echo ""

echo "--- 当前字体检测 ---"

FONT_FOUND=0

# ---- iTerm2（macOS）：唯一能可靠获取“当前会话”所用字体的场景 ----
if [[ "$TERM_PROGRAM" == "iTerm.app" ]]; then
  PLIST="$HOME/Library/Preferences/com.googlecode.iterm2.plist"

  if [[ ! -f "$PLIST" ]]; then
    echo "iTerm2: 未找到配置文件 $PLIST"
  elif [[ ! -x /usr/libexec/PlistBuddy ]]; then
    echo "iTerm2: 缺少 PlistBuddy，无法读取字体"
  else
    CURRENT_PROFILE=$(osascript -e 'tell application "iTerm2" to profile name of current session of current window' 2>/dev/null)

    if [[ -z "$CURRENT_PROFILE" ]]; then
      echo "iTerm2: 无法通过 AppleScript 获取当前 Profile 名称"
    else
      COUNT=$(/usr/libexec/PlistBuddy -c "Print :New\ Bookmarks:" "$PLIST" 2>/dev/null | grep -c "Guid")

      for idx in $(seq 0 "$COUNT"); do
        NAME=$(/usr/libexec/PlistBuddy -c "Print :New\ Bookmarks:$idx:Name:" "$PLIST" 2>/dev/null)
        if [[ "$NAME" == "$CURRENT_PROFILE" ]]; then
          NORMAL_FONT=$(/usr/libexec/PlistBuddy -c "Print :New\ Bookmarks:$idx:Normal\ Font:" "$PLIST" 2>/dev/null)
          USE_NON_ASCII=$(/usr/libexec/PlistBuddy -c "Print :New\ Bookmarks:$idx:Use\ Non-ASCII\ Font:" "$PLIST" 2>/dev/null)

          FONT_STR="$NORMAL_FONT"
          if [[ "$USE_NON_ASCII" == "true" ]]; then
            NON_ASCII_FONT=$(/usr/libexec/PlistBuddy -c "Print :New\ Bookmarks:$idx:Non\ Ascii\ Font:" "$PLIST" 2>/dev/null)
            if [[ "$NON_ASCII_FONT" != "$NORMAL_FONT" ]]; then
              FONT_STR="$NORMAL_FONT / $NON_ASCII_FONT (非 ASCII)"
            fi
          fi

          echo "iTerm2 (Profile: $CURRENT_PROFILE) 字体: $FONT_STR"
          FONT_FOUND=1
          break
        fi
      done

      if [[ $FONT_FOUND -eq 0 ]]; then
        echo "iTerm2: 在配置文件中未找到与当前 Profile「$CURRENT_PROFILE」匹配的条目"
      fi
    fi
  fi
fi

# ---- 无法获取的环境：明确说明 ----
if [[ $FONT_FOUND -eq 0 ]]; then
  if [[ -n "$TMUX" ]]; then
    echo "tmux: 无法获取外层终端正在使用的字体。tmux 只是字节转发层，不感知字体设置。"
  elif [[ -n "$WT_SESSION" ]]; then
    echo "Windows Terminal: 无法从 Shell 内部获取当前 Profile 正在渲染的字体。"
    echo "Windows Terminal 没有提供可供 Shell 查询运行时字体的接口。"
  elif [[ "$TERM_PROGRAM" == "vscode" ]]; then
    echo "VS Code 终端: 无法从 Shell 内部获取当前终端字体。"
  else
    echo "无法自动获取当前终端字体（终端类型: ${TERM_PROGRAM:-未知}）。"
    echo "Shell 无法查询大多数终端模拟器正在使用的字体。"
  fi
fi

echo ""
echo "=== 说明 ==="
echo "若图标显示异常：请确认终端字体为 Nerd Font（名称通常含 \"Nerd\" 或 \"NF\"）。"
echo "tmux 内显示异常时，优先检查 tmux 的 default-terminal 设置（建议 tmux-256color）。"
