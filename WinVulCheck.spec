# PyInstaller build for the desktop window: one WinVulCheck.exe, no console.
#   python -m PyInstaller --noconfirm WinVulCheck.spec
# Output: dist\WinVulCheck.exe. Data and reports live in %LOCALAPPDATA%\WinVulCheck.

a = Analysis(
    ['WinVulCheck.pyw'],
    pathex=['.'],
    datas=[('wvs/demo_cves.json', 'wvs'), ('data/iocs.json', 'data')],
    # gui.py imports the command-line module inside a function.
    hiddenimports=['winvulnscan'],
    excludes=['unittest', 'pydoc', 'test'],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='WinVulCheck',
    console=False,
    # UPX-packed executables are flagged by antivirus more often.
    upx=False,
)
