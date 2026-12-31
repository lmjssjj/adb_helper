# -*- mode: python ; coding: utf-8 -*-
# 单文件窗口程序打包配置
# 用法: pyinstaller adb_helper.spec --noconfirm
# 输出: dist/adb_helper.exe

a = Analysis(
    ['src/adb_helper.py'],
    pathex=['src'],
    binaries=[],
    datas=[('scrcpy', 'scrcpy'), ('ico.ico', '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='adb_helper',
    icon='ico.ico',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
