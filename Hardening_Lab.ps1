$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[CHYBA] Tento skript musíš spustit jako Správce (Run as Administrator)!" -ForegroundColor Red
    Pause
    Exit
}

Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "   SPOUŠTÍM AUTOMATICKÝ HARDENING SYSTÉMU (LAB)       " -ForegroundColor Cyan
Write-Host "======================================================" -ForegroundColor Cyan

# --- 1. LSASS & CREDENTIALS ---
Write-Host "`n[1/6] Konfigurace LSASS a ochrany přihlašovacích údajů..." -ForegroundColor Yellow
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -PropertyType DWORD -Force | Out-Null
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Force | Out-Null
Write-Host "  -> RunAsPPL = 1 a WDigest UseLogonCredential = 0 nastaveno." -ForegroundColor Green

# --- 2. SÍŤ & FIREWALL (LLMNR, SMBv1, SMB Signing, Telnet) ---
Write-Host "`n[2/6] Síťový hardening (LLMNR, SMBv1, SMB Signing, Firewall)..." -ForegroundColor Yellow
New-Item -Path "HKLM:\Software\Policies\Microsoft\Windows NT" -Name "DNSClient" -ErrorAction SilentlyContinue | Out-Null
New-ItemProperty -Path "HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -PropertyType DWORD -Force | Out-Null
Write-Host "  -> LLMNR vypnuto (EnableMulticast = 0)." -ForegroundColor Green

try {
    Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -ErrorAction Stop | Out-Null
    Write-Host "  -> SMBv1 odinstalováno." -ForegroundColor Green
} catch {
    Write-Host "  -> SMBv1 už je vypnuté nebo není v systému." -ForegroundColor DarkGray
}

Set-SmbServerConfiguration -RequireSecuritySignature $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -Force
Write-Host "  -> SMB Signing vynuceno (klient i server)." -ForegroundColor Green

Remove-NetFirewallRule -DisplayName "Blokace Telnet Out" -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "Blokace Telnet Out" -Direction Outbound -Protocol TCP -RemotePort 23 -Action Block | Out-Null
Write-Host "  -> Firewall pravidlo pro blokaci odchozího Telnetu (TCP 23) vytvořeno." -ForegroundColor Green

# --- 3. UAC HARDENING ---
Write-Host "`n[3/6] UAC Hardening na maximum..." -ForegroundColor Yellow
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "ConsentPromptBehaviorAdmin" -Value 2 -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "FilterAdministratorToken" -Value 1 -Force | Out-Null
Write-Host "  -> ConsentPromptBehaviorAdmin = 2 a FilterAdministratorToken = 1." -ForegroundColor Green

# --- 4. DEFENDER & ASR PRAVIDLA ---
Write-Host "`n[4/6] Windows Defender & ASR pravidla..." -ForegroundColor Yellow
try {
    Set-MpPreference -MAPSReporting Advanced -ErrorAction Stop
    Set-MpPreference -SubmitSamplesConsent SendSafeSamples
    Set-MpPreference -CloudBlockLevel HighPlus
    Set-MpPreference -PUAProtection Enabled
    Set-MpPreference -DisableTamperProtection $false
    Write-Host "  -> Defender Cloud (HighPlus), PUAProtection a Tamper Protection aktivovány." -ForegroundColor Green

    # ASR Pravidla (Block = Enabled)
    Add-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a -AttackSurfaceReductionRules_Actions Enabled
    Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled
    Add-MpPreference -AttackSurfaceReductionRules_Ids be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 -AttackSurfaceReductionRules_Actions Enabled
    Write-Host "  -> 3x ASR pravidlo (Office child process, LSASS handle, Email skripty) aktivováno." -ForegroundColor Green
} catch {
    Write-Host "  -> [INFO] Defender/ASR nelze upravit (pravděpodobně běží jiný AV nebo starší edice Windows)." -ForegroundColor DarkYellow
}

# --- 5. USB ÚLOŽIŠTĚ & AUDIT LOGOVÁNÍ ---
Write-Host "`n[5/6] Blokace USB úložišť a zapnutí auditu (4625, 4688 + CmdLine)..." -ForegroundColor Yellow
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name "Start" -Value 4 -Force | Out-Null
Write-Host "  -> USBSTOR Start = 4 (USB flash disky zakázány)." -ForegroundColor Green

auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord -Force | Out-Null
Write-Host "  -> Audit Logon (4624/4625) a Process Creation vč. CommandLine (4688) aktivován." -ForegroundColor Green

# --- 6. POWERSHELL CONSTRAINED LANGUAGE MODE (Až nakonec, aby nezablokoval předchozí příkazy!) ---
Write-Host "`n[6/6] Zamknutí PowerShellu do Constrained Language Mode (CLM)..." -ForegroundColor Yellow
[Environment]::SetEnvironmentVariable("__PSLockdownPolicy", "4", "Machine")
Write-Host "  -> __PSLockdownPolicy = 4 nastaveno (projeví se v novém okně PowerShellu)." -ForegroundColor Green

# ==============================================================================
# RYCHLÁ VERIFIKACE (KONTROLNÍ REPORT)
# ==============================================================================
Write-Host "`n======================================================" -ForegroundColor Cyan
Write-Host "   KONTROLNÍ REPORT HARDENINGU                        " -ForegroundColor Cyan
Write-Host "======================================================" -ForegroundColor Cyan

$ppl = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
$wdigest = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name UseLogonCredential -ErrorAction SilentlyContinue).UseLogonCredential
$llmnr = (Get-ItemProperty "HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -ErrorAction SilentlyContinue).EnableMulticast
$uacAdmin = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin
$uacFilter = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name FilterAdministratorToken -ErrorAction SilentlyContinue).FilterAdministratorToken
$usbstor = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name Start -ErrorAction SilentlyContinue).Start
$cmdline = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
$smb1 = (Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction SilentlyContinue).State

Write-Host "LSASS RunAsPPL (očekáváno 1):              $ppl"
Write-Host "WDigest UseLogonCredential (očekáváno 0):  $wdigest"
Write-Host "LLMNR EnableMulticast (očekáváno 0):       $llmnr"
Write-Host "SMBv1 Stav (očekáváno Disabled):           $smb1"
Write-Host "UAC ConsentPromptBehaviorAdmin (oč. 2):    $uacAdmin"
Write-Host "UAC FilterAdministratorToken (oč. 1):      $uacFilter"
Write-Host "USBSTOR Start (očekáváno 4):               $usbstor"
Write-Host "Audit CommandLine (očekáváno 1):           $cmdline"

Write-Host "`n[HOTOVO] Pro plné projevení změn (PPL, CLM, SMBv1) restartuj virtuální stroj!" -ForegroundColor Green
Pause