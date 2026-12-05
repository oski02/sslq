<#
.SYNOPSIS
  sslq Windows collector: exports certificate stores, SSH keys, Secure Boot
  key databases and the local TLS cipher configuration so that
  `sslq.py --host --path <OutDir> --esl <OutDir>\efi\*.esl` can classify them.

.DESCRIPTION
  Read-only. Exports PUBLIC certificates only (.cer). Private keys are never
  exported; the script records whether a certificate has an associated
  private key and its provider (CNG/CSP/TPM) in certs_meta.csv.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\windows_inventory.ps1 -OutDir C:\sslq_inv
  # copy C:\sslq_inv to the analysis host, then:
  python3 sslq.py --host --path ./sslq_inv --esl ./sslq_inv/efi/PK.esl ./sslq_inv/efi/KEK.esl ./sslq_inv/efi/db.esl --html report.html
#>
param(
  [string]$OutDir = "$env:TEMP\sslq_inventory",
  [switch]$IncludeRoots   # include Root/AuthRoot trust stores (large, mostly public CAs)
)

$ErrorActionPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $OutDir, "$OutDir\certs", "$OutDir\efi", "$OutDir\ssh" | Out-Null

# 1. Certificate stores (LocalMachine + CurrentUser)
$stores = @('My', 'WebHosting', 'Remote Desktop', 'CA', 'TrustedPublisher')
if ($IncludeRoots) { $stores += @('Root', 'AuthRoot') }
$meta = @()
foreach ($loc in @('LocalMachine', 'CurrentUser')) {
  foreach ($st in $stores) {
    $path = "Cert:\$loc\$st"
    if (-not (Test-Path $path)) { continue }
    Get-ChildItem $path | ForEach-Object {
      $safe = ($loc + '_' + ($st -replace '\s', '') + '_' + $_.Thumbprint)
      [IO.File]::WriteAllBytes("$OutDir\certs\$safe.cer", $_.RawData)
      $prov = ''
      if ($_.HasPrivateKey) {
        try {
          $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($_)
          if ($k -and $k.Key) { $prov = $k.Key.Provider.Provider }
        } catch {}
      }
      $meta += [pscustomobject]@{
        Store = "$loc\$st"; Thumbprint = $_.Thumbprint; Subject = $_.Subject
        NotAfter = $_.NotAfter.ToString('s'); HasPrivateKey = $_.HasPrivateKey; KeyProvider = $prov
      }
    }
  }
}
$meta | Export-Csv -NoTypeInformation -Encoding UTF8 "$OutDir\certs_meta.csv"

# 2. IIS / HTTP.sys bindings (which certificate serves which endpoint)
netsh http show sslcert | Out-File -Encoding UTF8 "$OutDir\httpsys_sslcert.txt"

# 3. Secure Boot key databases (requires admin + UEFI)
try {
  $sb = Confirm-SecureBootUEFI
  "SecureBoot=$sb" | Out-File -Encoding ASCII "$OutDir\efi\secureboot_state.txt"
  foreach ($v in @('PK', 'KEK', 'db')) {
    $var = Get-SecureBootUEFI -Name $v
    if ($var -and $var.Bytes) { [IO.File]::WriteAllBytes("$OutDir\efi\$v.esl", $var.Bytes) }
  }
} catch {
  "SecureBoot=unavailable ($($_.Exception.Message))" | Out-File -Encoding ASCII "$OutDir\efi\secureboot_state.txt"
}

# 4. OpenSSH for Windows (public keys and server config only)
$sshPaths = @("$env:ProgramData\ssh", "$env:USERPROFILE\.ssh")
foreach ($p in $sshPaths) {
  if (Test-Path $p) {
    Get-ChildItem $p -File | Where-Object { $_.Name -like '*.pub' -or $_.Name -like 'authorized_keys*' -or $_.Name -eq 'sshd_config' -or $_.Name -eq 'administrators_authorized_keys' } |
      ForEach-Object { Copy-Item $_.FullName "$OutDir\ssh\" -Force }
  }
}

# 5. Schannel configuration: enabled TLS groups / cipher suites order
try {
  Get-TlsEccCurve | Out-File -Encoding UTF8 "$OutDir\schannel_curves.txt"
  Get-TlsCipherSuite | Select-Object Name, Exchange, Cipher, Hash, Protocols |
    Export-Csv -NoTypeInformation -Encoding UTF8 "$OutDir\schannel_ciphersuites.csv"
} catch {}

Write-Host "[sslq] Inventory written to $OutDir"
