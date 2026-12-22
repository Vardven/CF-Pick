@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo   CF-Pick 重新打包
echo ============================================
rem 编码说明：保持原有 chcp 65001 + UTF-8 无 BOM 中文提示，不引入新写法；
rem echo 文案里不用英文括号和特殊符号，避免批处理解析出问题

where python >nul 2>nul
if errorlevel 1 goto :nopython

rem 必需文件先查齐，缺哪个直接报哪个，不等 PyInstaller 报错才发现
rem cf-domains.txt 沿用旧习惯：本目录没有就去父目录找一份
if exist cf-domains.txt goto :domains_ok
if not exist ..\cf-domains.txt goto :domains_ok
echo [*] 本目录没有 cf-domains.txt，从父目录复制一份
copy /y ..\cf-domains.txt . >nul
if errorlevel 1 goto :copyfail
:domains_ok
set MISSING=
if not exist cfpick.py set MISSING=%MISSING% cfpick.py
if not exist ui.html set MISSING=%MISSING% ui.html
if not exist cf-domains.txt set MISSING=%MISSING% cf-domains.txt
if not exist cf-asn.txt set MISSING=%MISSING% cf-asn.txt
if defined MISSING goto :missing

rem 依赖版本与 CI 对齐：pyinstaller 锁 6.22.3，pywebview 锁 6.x
python -c "import importlib.metadata as m,sys; sys.exit(0 if m.version('pyinstaller')=='6.22.3' else 1)" >nul 2>nul
if not errorlevel 1 goto :pyi_ok
echo [*] 安装 pyinstaller 6.22.3 ...
python -m pip install -q "pyinstaller==6.22.3"
if errorlevel 1 goto :pipfail
:pyi_ok

python -c "import importlib.metadata as m,sys; sys.exit(0 if m.version('pywebview').split('.')[0]=='6' else 1)" >nul 2>nul
if not errorlevel 1 goto :wv_ok
echo [*] 安装 pywebview 6.x 内嵌窗口 ...
python -m pip install -q "pywebview>=6.0,<7"
if errorlevel 1 goto :pipfail
:wv_ok

if exist icon.ico goto :icon_ok
echo [*] 没有 icon.ico，生成一份 ...
python gen_icon.py
if errorlevel 1 goto :genfail
if not exist icon.ico goto :genfail
:icon_ok

rem splash.png 缺失时 gen_splash.py 需要 Pillow，先装好再生成，失败就停
if exist splash.png goto :splash_ok
python -c "import PIL" >nul 2>nul
if not errorlevel 1 goto :splash_gen
echo [*] 生成 splash.png 需要 Pillow，安装中 ...
python -m pip install -q Pillow
if errorlevel 1 goto :pipfail
:splash_gen
echo [*] 生成 splash.png ...
python gen_splash.py
if errorlevel 1 goto :genfail
if not exist splash.png goto :genfail
:splash_ok

set SPLASH=
python -c "import tkinter" >nul 2>nul
if errorlevel 1 goto :splash_skip
set SPLASH=--splash "splash.png"
goto :build
:splash_skip
echo [!] 当前 Python 没有 tkinter，本次打包不带启动图
:build
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name "CF-Pick" ^
  --icon "icon.ico" %SPLASH% --collect-all webview ^
  --hidden-import webview.platforms.winforms --hidden-import clr ^
  --add-data "ui.html;." --add-data "cf-domains.txt;." --add-data "cf-asn.txt;." cfpick.py
if errorlevel 1 goto :buildfail
if not exist dist\CF-Pick.exe goto :buildfail

rem 输出到父目录是作者的旧习惯，成功失败都明说，不报假成功
copy /y dist\CF-Pick.exe ..\CF-Pick.exe >nul
if errorlevel 1 goto :outfail
if not exist ..\CF-Pick.exe goto :outfail
echo.
echo [ok] 打包完成，exe 已输出到父目录 ..\CF-Pick.exe
echo      仓库内 dist\CF-Pick.exe 也有一份
pause
exit /b 0

:nopython
echo [x] 没找到 python，请先安装并加入 PATH
pause
exit /b 1

:missing
echo [x] 缺少必需文件：%MISSING%
echo     请确认在完整的 CF-Pick 仓库目录里运行 build.cmd
pause
exit /b 1

:copyfail
echo [x] 从父目录复制 cf-domains.txt 失败，请检查文件占用和目录权限
pause
exit /b 1

:pipfail
echo [x] pip 安装依赖失败，请检查网络和 pip 输出后重试
pause
exit /b 1

:genfail
echo [x] 生成 icon.ico 或 splash.png 失败，看上面的报错
pause
exit /b 1

:buildfail
echo [x] PyInstaller 打包失败，看上面的报错
pause
exit /b 1

:outfail
echo [x] exe 已生成在 dist\CF-Pick.exe，但复制到父目录 ..\CF-Pick.exe 失败
echo     多半是父目录只读或旧 exe 正在运行，先关掉再重试
pause
exit /b 1
