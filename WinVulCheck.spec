# PyInstaller build for the desktop window: one WinVulCheck.exe, no console.
#   python -m PyInstaller --noconfirm WinVulCheck.spec
# Output: dist\WinVulCheck.exe. Data and reports live in %LOCALAPPDATA%\WinVulCheck.

a = Analysis(
    ['WinVulCheck.pyw'],
    pathex=['.'],
    datas=[('wvs/demo_cves.json', 'wvs'), ('data/iocs.json', 'data')],
    # Imported inside functions: the command-line module by gui.py, and the
    # anthropic package by ai.py only when the Claude choice is used.
    hiddenimports=['winvulnscan', 'anthropic'],
    # Optional imports of pydantic and anthropic that a run never loads; left
    # in, they would triple the exe's size.
    excludes=['unittest', 'pydoc', 'test', 'numpy', 'mypy', 'pygments', 'rich', 'click', 'PIL',
              'setuptools', 'pkg_resources', 'IPython', 'pytest', 'hypothesis', 'ast_serialize', 'librt'],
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
