a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[('C:/Program Files/Git/ucrt64/bin/openssl.exe', 'openssl'), ('C:/Program Files/Git/ucrt64/bin/libcrypto-3-x64.dll', 'openssl'), ('C:/Program Files/Git/ucrt64/bin/libssl-3-x64.dll', 'openssl')],
    datas=[('C:/Program Files/Git/ucrt64/etc/ssl/openssl.cnf', 'openssl')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='ghx',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='ghx',
)
