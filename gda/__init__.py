"""GDA — GitHub 下载加速子项目。

与主项目 GHX 共用同一代码仓库、配置目录约定和版本号（config.VERSION）。
既可作为独立程序运行/打包（python -m gda 或 gda.exe），也可作为 GHX
菜单栏「工具 → 下载加速…」的内嵌窗口使用。
"""
from __future__ import annotations

import config

__version__ = config.VERSION
APP_NAME = "GDA"
APP_TITLE = "GDA 下载加速"
REPO_URL = "https://github.com/zsh-cn/ghx"
