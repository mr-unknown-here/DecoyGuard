# Signs a DecoyGuard release so the app will accept it as an update.
#   First time:     .\Sign Release.ps1            creates the key and fills in source\UpdateKey.cs
#   Each release:   .\Sign Release.ps1 -File DecoyGuard.exe     creates DecoyGuard.exe.sig to add to the release
#   Back up:        .\Sign Release.ps1 -Backup E:\key.xml       keep it on a USB drive, never on GitHub
# The private key stays on this PC, locked to your Windows account.
param([string]$File, [string]$Backup)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$dir = Join-Path $env:APPDATA 'DecoyGuardSigning'
$keyFile = Join-Path $dir 'key.dat'
$source = Join-Path $PSScriptRoot 'source\UpdateKey.cs'

if (-not (Test-Path -LiteralPath $keyFile)) {
    if ($File -or $Backup) { throw 'There is no signing key on this PC yet. Run this script once without options first.' }
    if ((Get-Content -LiteralPath $source -Raw) -match '<RSAKeyValue>') { throw 'The source already has a release key made on another PC. Making a new one would stop updates for everyone who has the app.' }
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(3072)
    $rsa.PersistKeyInCsp = $false
    [void](New-Item -ItemType Directory -Force -Path $dir)
    $secret = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($rsa.ToXmlString($true)), $null, 'CurrentUser')
    [IO.File]::WriteAllBytes($keyFile, $secret)
    $code = [IO.File]::ReadAllText($source) -replace 'PublicXml = ""', ('PublicXml = "' + $rsa.ToXmlString($false) + '"')
    [IO.File]::WriteAllText($source, $code)
    $rsa.Dispose()
    'Key created. Commit source\UpdateKey.cs (it holds only the public half), then make a backup with -Backup.'
    return
}
$xml = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($keyFile), $null, 'CurrentUser'))
if ($Backup) { [IO.File]::WriteAllText($Backup, $xml); "Backup saved to $Backup. Anyone with this file can publish updates, so keep it offline."; return }
if (-not $File) { 'A key already exists. Use -File DecoyGuard.exe to sign, or -Backup to save a copy.'; return }
$path = (Resolve-Path -LiteralPath $File).ProviderPath
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
$rsa.PersistKeyInCsp = $false
$rsa.FromXmlString($xml)
$sig = $rsa.SignData([IO.File]::ReadAllBytes($path), 'SHA256')
$rsa.Dispose()
[IO.File]::WriteAllText("$path.sig", [Convert]::ToBase64String($sig))
"Signed. Add $path.sig to the GitHub release, next to DecoyGuard.exe."
