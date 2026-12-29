$ErrorActionPreference = 'Stop'

$cmake = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $cmake)) { $cmake = "cmake" }

Write-Host "== [1/3] Bien dich toan bo he thong C++17 Release x64 ==" -ForegroundColor Cyan
& $cmake -B build -A x64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build build --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "== [2/3] Kiem tra va dong goi 1 file cai dat duy nhat (Inno Setup) ==" -ForegroundColor Cyan
$isccCandidates = @(
  "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $iscc) {
  Write-Host "Dang cai dat Inno Setup 6 tu dong qua winget..." -ForegroundColor Yellow
  winget install JRSoftware.InnoSetup --accept-package-agreements --accept-source-agreements
  $iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

New-Item -ItemType Directory -Force -Path "installer\Output" | Out-Null

if ($iscc) {
  & $iscc "installer\LabManager.iss"
  if ($LASTEXITCODE -ne 0) {
    Write-Host "LOI! Dong goi Inno Setup that bai (Ma loi: $LASTEXITCODE)." -ForegroundColor Red
    exit $LASTEXITCODE
  }
  Write-Host "THANH CONG! File cai dat duy nhat nam tai: installer\Output\LabManager_Setup.exe" -ForegroundColor Green
} else {
  Write-Host "Chua tim thay ISCC.exe. Hay kiem tra lai duong dan cai dat Inno Setup 6." -ForegroundColor Red
  exit 1
}

Write-Host "== [3/3] Xuat file cap nhat OTA (lab_agent.exe) ==" -ForegroundColor Cyan
Copy-Item "build\Release\lab_agent.exe" "installer\Output\lab_agent.exe" -Force
Write-Host "Hoan tat! Ban co the upload LabManager_Setup.exe va lab_agent.exe len GitHub Releases." -ForegroundColor Green