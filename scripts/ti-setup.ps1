<#
.SYNOPSIS
  Nhập hoặc cập nhật API key Threat Intelligence vào siem-mcp\.env (ẩn ký tự khi nhập).
.DESCRIPTION
  Script không in API key ra màn hình và không gửi lên chat.
  File siem-mcp\.env đã nằm trong .gitignore.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "siem-mcp/scripts/ti-setup.ps1" -KeyName VIRUSTOTAL_API_KEY -Test
  powershell -ExecutionPolicy Bypass -File "siem-mcp/scripts/ti-setup.ps1" -KeyName ABUSECH_AUTH_KEY
#>
param(
  [ValidateSet('ABUSEIPDB_API_KEY', 'VIRUSTOTAL_API_KEY', 'ABUSECH_AUTH_KEY', 'IPINFO_TOKEN', 'URLSCAN_API_KEY', 'NVD_API_KEY', 'OTX_API_KEY', 'GREYNOISE_API_KEY', 'CLEANTALK_API_KEY')]
  [string]$KeyName = '',
  [switch]$All,
  [switch]$Test
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Resolve-Path (Join-Path $scriptDir '..')
$envPath = Join-Path $rootDir '.env'

$supportedKeys = @(
  @{ Name = 'VIRUSTOTAL_API_KEY'; Label = 'VirusTotal API Key (on-demand IP/Domain/URL/Hash — 4/phut, 500/ngay)'; Url = 'https://www.virustotal.com/gui/my-apikey' },
  @{ Name = 'ABUSEIPDB_API_KEY'; Label = 'AbuseIPDB API Key (bat buoc cho AbuseIPDB — 1000/ngay)'; Url = 'https://www.abuseipdb.com/account/api' },
  @{ Name = 'ABUSECH_AUTH_KEY'; Label = 'abuse.ch Auth-Key (1 key free cho ThreatFox + URLhaus + MalwareBazaar)'; Url = 'https://auth.abuse.ch/' },
  @{ Name = 'IPINFO_TOKEN'; Label = 'IPInfo Token (tuy chon — mo khoa IPinfo Lite khong gioi han)'; Url = 'https://ipinfo.io/account/token' },
  @{ Name = 'URLSCAN_API_KEY'; Label = 'urlscan.io API Key (tuy chon — tang han muc search/scan)'; Url = 'https://urlscan.io/user/profile/' },
  @{ Name = 'NVD_API_KEY'; Label = 'NIST NVD API Key (tuy chon — tang tu 5 len 50 req/30s)'; Url = 'https://nvd.nist.gov/developers/request-an-api-key' },
  @{ Name = 'OTX_API_KEY'; Label = 'AlienVault OTX API Key (tuy chon — on dinh hon)'; Url = 'https://otx.alienvault.com/api' },
  @{ Name = 'GREYNOISE_API_KEY'; Label = 'GreyNoise API Key (tuy chon — Community 50/tuan)'; Url = 'https://viz.greynoise.io/account/api-key' },
  @{ Name = 'CLEANTALK_API_KEY'; Label = 'CleanTalk Auth Key (tuy chon)'; Url = 'https://cleantalk.org/my/profile' }
)

function Set-EnvFileKey {
  param([string]$Path, [string]$Name, [string]$Value)
  $lines = @()
  if (Test-Path $Path) {
    $lines = Get-Content -Path $Path -Encoding UTF8
  }
  $updated = $false
  $newLines = foreach ($line in $lines) {
    if ($line -match "^\s*$([regex]::Escape($Name))\s*=") {
      $updated = $true
      "$Name=$Value"
    } else {
      $line
    }
  }
  if (-not $updated) {
    if ($newLines.Count -gt 0 -and $newLines[-1] -ne '') {
      $newLines += ''
    }
    $newLines += "$Name=$Value"
  }
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllLines($Path, [string[]]$newLines, $utf8NoBom)
}

function Prompt-And-Save {
  param($Spec)
  Write-Host ""
  Write-Host "[$($Spec.Name)] $($Spec.Label)" -ForegroundColor Cyan
  Write-Host "  Lay key tai: $($Spec.Url)" -ForegroundColor DarkGray
  $sec = Read-Host -Prompt "  Nhap gia tri (Enter de bo qua)" -AsSecureString
  $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try {
    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr).Trim()
  } finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
  if ([string]::IsNullOrWhiteSpace($plain)) {
    Write-Host "  -> Bo qua $($Spec.Name)." -ForegroundColor Yellow
    return $false
  }
  Set-EnvFileKey -Path $envPath -Name $Spec.Name -Value $plain
  Write-Host "  -> Da luu $($Spec.Name) vao $envPath (do dai=$($plain.Length))." -ForegroundColor Green
  return $true
}

Write-Host "=== Cau hinh Threat Intelligence API Keys ===" -ForegroundColor White
Write-Host "File dich: $envPath (da nam trong .gitignore)" -ForegroundColor DarkGray

$selectedName = $KeyName
if ($KeyName) {
  $spec = $supportedKeys | Where-Object { $_.Name -eq $KeyName } | Select-Object -First 1
  Prompt-And-Save $spec | Out-Null
} elseif ($All) {
  foreach ($spec in $supportedKeys) {
    Prompt-And-Save $spec | Out-Null
  }
} else {
  Write-Host ""
  for ($i = 0; $i -lt $supportedKeys.Count; $i++) {
    Write-Host "  [$($i+1)] $($supportedKeys[$i].Name) - $($supportedKeys[$i].Label)"
  }
  Write-Host "  [A] Nhap tat ca"
  Write-Host "  [Q] Thoat"
  $choice = (Read-Host "Chon muc (mac dinh 1 = VIRUSTOTAL_API_KEY)").Trim()
  if ([string]::IsNullOrEmpty($choice)) { $choice = '1' }
  if ($choice -match '^[Qq]$') { exit 0 }
  if ($choice -match '^[Aa]$') {
    foreach ($spec in $supportedKeys) { Prompt-And-Save $spec | Out-Null }
  } elseif ($choice -match "^[1-$($supportedKeys.Count)]$") {
    $spec = $supportedKeys[[int]$choice - 1]
    $selectedName = $spec.Name
    Prompt-And-Save $spec | Out-Null
  } else {
    Write-Host "Lua chon khong hop le." -ForegroundColor Red
    exit 1
  }
}

Write-Host ""
Write-Host "Kiem tra trang thai cau hinh..." -ForegroundColor Cyan
node (Join-Path $scriptDir 'ti-cli.mjs') status

if ($Test) {
  Write-Host ""
  if ($selectedName -eq 'VIRUSTOTAL_API_KEY') {
    Write-Host "Dang kiem tra thu IP mau 8.8.8.8 (VirusTotal — 1 request)..." -ForegroundColor Cyan
    node (Join-Path $scriptDir 'ti-cli.mjs') check 8.8.8.8 --providers virustotal
  } elseif ($selectedName -eq 'ABUSECH_AUTH_KEY') {
    Write-Host "Dang kiem tra thu hash mau (MalwareBazaar — 1 request)..." -ForegroundColor Cyan
    node (Join-Path $scriptDir 'ti-cli.mjs') indicator 44d88612fea8a8f36de82e1278abb02f --type hash --providers malwarebazaar
  } else {
    Write-Host "Dang kiem tra thu IP mau 8.8.8.8 (AbuseIPDB)..." -ForegroundColor Cyan
    node (Join-Path $scriptDir 'ti-cli.mjs') check 8.8.8.8 --providers abuseipdb
  }
}
