# Wraps FlowLink.exe in an unsigned .msix for the Microsoft Store (the Store signs it on upload).
# Needs the Windows SDK. Identity values come from Partner Center > Product identity.
param(
    [Parameter(Mandatory)] [string] $Exe,
    [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
    [string] $OutDir = '.',
    [string] $IdentityName = $env:MSIX_IDENTITY_NAME,
    [string] $Publisher = $env:MSIX_PUBLISHER,
    [string] $PublisherName = $env:MSIX_PUBLISHER_NAME
)
$ErrorActionPreference = 'Stop'
if (-not ($IdentityName -and $Publisher -and $PublisherName)) { throw 'Set MSIX_IDENTITY_NAME, MSIX_PUBLISHER and MSIX_PUBLISHER_NAME.' }

$desktop = Split-Path $PSScriptRoot
$cargo = Get-Content "$desktop\src-tauri\Cargo.toml" -Raw
if ($cargo -notmatch '(?m)^version = "(\d+\.\d+\.\d+)"') { throw 'No version in Cargo.toml' }
$version = "$($Matches[1]).0"

$stage = Join-Path ([IO.Path]::GetTempPath()) "flowlink-msix-$Arch"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force "$stage\Assets", $OutDir | Out-Null
Copy-Item $Exe "$stage\FlowLink.exe"
foreach ($logo in 'StoreLogo', 'Square150x150Logo', 'Square44x44Logo') {
    Copy-Item "$desktop\src-tauri\icons\$logo.png" "$stage\Assets\"
}
$manifest = Get-Content "$PSScriptRoot\AppxManifest.xml" -Raw
$values = @{ IDENTITY_NAME = $IdentityName; PUBLISHER = $Publisher; PUBLISHER_NAME = $PublisherName; VERSION = $version; ARCH = $Arch }
foreach ($key in $values.Keys) { $manifest = $manifest.Replace("{$key}", [Security.SecurityElement]::Escape($values[$key])) }
[IO.File]::WriteAllText("$stage\AppxManifest.xml", $manifest)

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" | Sort-Object FullName | Select-Object -Last 1
if (-not $makeappx) { throw 'makeappx.exe not found (install the Windows SDK)' }
$out = Join-Path (Resolve-Path $OutDir) "FlowLink-$version-$Arch.msix"
& $makeappx.FullName pack /o /d $stage /p $out | Select-Object -Last 2
if ($LASTEXITCODE -ne 0) { throw 'makeappx failed' }
Remove-Item -Recurse -Force $stage
Write-Host $out
