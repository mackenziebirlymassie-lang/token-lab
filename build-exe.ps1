$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $Csc)) {
  throw "C# compiler not found at $Csc"
}

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

node "desktop\make-icon.mjs"
if ($LASTEXITCODE -ne 0) {
  throw "Icon generation failed."
}

$OutExe = Join-Path $Root "dist\TOKEN-LAB.exe"

& $Csc `
  /nologo `
  /optimize+ `
  /target:winexe `
  "/out:$OutExe" `
  /win32icon:desktop\token-lab.ico `
  /reference:System.Windows.Forms.dll `
  /reference:System.Drawing.dll `
  /resource:app.html,index.html `
  /resource:style.css,style.css `
  /resource:crypto.js,crypto.js `
  /resource:protocol.js,protocol.js `
  /resource:ui-shared.js,ui-shared.js `
  /resource:app.js,app.js `
  desktop\Program.cs

if ($LASTEXITCODE -ne 0) {
  throw "csc.exe compilation failed with exit code $LASTEXITCODE"
}

$FileInfo = Get-Item $OutExe
$SizeKB = [math]::Round($FileInfo.Length / 1KB, 2)
Write-Output ("Built: {0} ({1} KB)" -f $FileInfo.FullName, $SizeKB)

$Report = Join-Path $env:TEMP "token-lab-exe-selfcheck.txt"
$Proc = Start-Process -FilePath $OutExe -ArgumentList @("--self-check", $Report) -Wait -PassThru
if ($Proc.ExitCode -ne 0) {
  if (Test-Path $Report) { Get-Content $Report | Write-Output }
  throw "TOKEN-LAB.exe --self-check failed with exit code $($Proc.ExitCode)"
}

Get-Content $Report | Write-Output
Remove-Item $Report -ErrorAction SilentlyContinue
