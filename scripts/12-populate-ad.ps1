#Requires -RunAsAdministrator
<#
 Populates acme.local over PowerShell Direct: OUs, departments, users, groups, service accounts, password policy,
 baseline GPO, and a few planted weaknesses (see SPOILERS.md; don't read before you audit the org).
 Safe to re-run: existing objects are kept and user passwords are reset to match the new acme-users.csv.
 Run after DC01 has rebooted from 11-build-dc.ps1. Passwords are saved to acme-users.csv (lab only; keep out of git/sync).
#>
. "$PSScriptRoot\common.ps1"
$ErrorActionPreference = 'Stop'
$pw  = Read-Host 'ACME\Administrator password (same as the DC01 Administrator password)' -AsSecureString
$dom = Get-DomainCred $pw
Wait-VMReady DC01 $dom 20

$people = @(
 # name, sam, department, title
 @('Alice Morgan','amorgan','Executive','CEO'),        @('Brian Chen','bchen','Executive','COO'),
 @('Carla Diaz','cdiaz','IT','IT Manager'),            @('Dev Patel','dpatel','IT','Systems Administrator'), @('Erin Walsh','ewalsh','IT','Helpdesk'),
 @('Frank Lopez','flopez','Finance','Finance Manager'),@('Grace Kim','gkim','Finance','Accountant'),         @('Hugo Rossi','hrossi','Finance','Payroll'),
 @('Irene Novak','inovak','HR','HR Manager'),          @('Jamal Ford','jford','HR','Recruiter'),
 @('Kara Singh','ksingh','Sales','Sales Lead'),        @('Liam Burke','lburke','Sales','Account Executive'), @('Maya Ortiz','mortiz','Sales','Account Executive'),
 @('Nolan Reed','nreed','Support','Support Lead'),     @('Olivia Grant','ogrant','Support','Support Agent'), @('Pavel Ivanov','pivanov','Support','Support Agent')
)

$out = Invoke-Command -VMName DC01 -Credential $dom -ArgumentList (,$people) -ScriptBlock {
  param($people)
  $ErrorActionPreference = 'Stop'
  Import-Module ActiveDirectory, GroupPolicy
  $base = 'DC=acme,DC=local'
  $root = "OU=Acme,$base"
  $creds = New-Object System.Collections.ArrayList

  function Try-Ignore([scriptblock]$s) { try { & $s | Out-Null } catch { } }   # idempotent steps: ignore "already exists/member"
  function New-Pass {
    $c = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#%'.ToCharArray()
    ((1..18 | ForEach-Object { $c | Get-Random }) -join '') + 'a1!'
  }
  function Ensure-User($sam, $name, $path, $pass, $extra) {
    $secure = ConvertTo-SecureString $pass -AsPlainText -Force
    if (Get-ADUser -Filter "SamAccountName -eq '$sam'") {
      Set-ADAccountPassword -Identity $sam -Reset -NewPassword $secure
    } else {
      $p = @{ Name=$name; SamAccountName=$sam; Path=$path; AccountPassword=$secure; Enabled=$true }
      foreach ($k in $extra.Keys) { $p[$k] = $extra[$k] }
      New-ADUser @p
    }
  }

  # --- password and lockout policy (baseline) ---
  Set-ADDefaultDomainPasswordPolicy -Identity acme.local -MinPasswordLength 14 -ComplexityEnabled $true `
      -LockoutThreshold 5 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00 -MaxPasswordAge 90.00:00:00 -PasswordHistoryCount 12

  # --- OU structure ---
  Try-Ignore { New-ADOrganizationalUnit -Name Acme -Path $base -ProtectedFromAccidentalDeletion $false }
  foreach ($ou in 'Users','Workstations','Servers','Unmanaged','Groups','ServiceAccounts') {
    Try-Ignore { New-ADOrganizationalUnit -Name $ou -Path $root -ProtectedFromAccidentalDeletion $false }
  }
  foreach ($d in 'Executive','IT','Finance','HR','Sales','Support') {
    Try-Ignore { New-ADOrganizationalUnit -Name $d -Path "OU=Users,$root" -ProtectedFromAccidentalDeletion $false }
  }
  foreach ($g in 'GG-Executive','GG-IT','GG-Finance','GG-HR','GG-Sales','GG-Support',
                 'GG-IT-Admins','GG-AI-Users','GG-AI-Admins','GG-AI-Approvers') {
    Try-Ignore { New-ADGroup -Name $g -GroupScope Global -Path "OU=Groups,$root" }
  }

  # --- users ---
  foreach ($p in $people) {
    $name = $p[0]; $sam = $p[1]; $dept = $p[2]; $title = $p[3]
    $pass = New-Pass
    $first, $last = $name.Split(' ')
    Ensure-User $sam $name "OU=$dept,OU=Users,$root" $pass @{
      GivenName=$first; Surname=$last; UserPrincipalName="$sam@acme.local"; EmailAddress="$sam@acme.local"
      Department=$dept; Title=$title; Company='Acme Corp'; ChangePasswordAtLogon=$false }
    Try-Ignore { Add-ADGroupMember -Identity "GG-$dept" -Members $sam }
    [void]$creds.Add([pscustomobject]@{ user=$sam; password=$pass; department=$dept; title=$title })
  }

  # --- role memberships ---
  foreach ($m in 'dpatel','cdiaz')            { Try-Ignore { Add-ADGroupMember -Identity 'GG-IT-Admins' -Members $m } }
  Try-Ignore { Add-ADGroupMember -Identity 'Domain Admins' -Members dpatel }
  # AcmeBot users = Support + Sales + IT; approvers = managers; admins = IT
  foreach ($m in 'nreed','ogrant','pivanov','ksingh','lburke','mortiz','cdiaz','dpatel','ewalsh') {
    Try-Ignore { Add-ADGroupMember -Identity 'GG-AI-Users' -Members $m }
  }
  Try-Ignore { Add-ADGroupMember -Identity 'GG-AI-Admins' -Members dpatel }
  foreach ($m in 'cdiaz','amorgan')            { Try-Ignore { Add-ADGroupMember -Identity 'GG-AI-Approvers' -Members $m } }

  # --- service account: read-only LDAP bind for Open WebUI ---
  $ldapPass = New-Pass
  Ensure-User 'svc_ldap' 'svc_ldap' "OU=ServiceAccounts,$root" $ldapPass @{ PasswordNeverExpires=$true; Description='Read-only LDAP bind for Open WebUI' }
  [void]$creds.Add([pscustomobject]@{ user='svc_ldap'; password=$ldapPass; department='service'; title='LDAP bind (read-only)' })

  # --- baseline GPO (registry-based), linked to Workstations and Servers ---
  Try-Ignore { New-GPO -Name 'ACME-Baseline-Computers' }
  $set = @(
   @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient','EnableMulticast',0),                          # disable LLMNR
   @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','RequireSecuritySignature',1),   # SMB signing (client)
   @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature',1),        # SMB signing (server)
   @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa','LmCompatibilityLevel',5),                                 # NTLMv2 only
   @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit','ProcessCreationIncludeCmdLine_Enabled',1),
   @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging','EnableScriptBlockLogging',1),
   @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender','DisableAntiSpyware',0),
   @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','InactivityTimeoutSecs',900)           # lock after 15 min
  )
  foreach ($s in $set) { Set-GPRegistryValue -Name 'ACME-Baseline-Computers' -Key $s[0] -ValueName $s[1] -Type DWord -Value $s[2] | Out-Null }
  foreach ($t in "OU=Workstations,$root","OU=Servers,$root") { Try-Ignore { New-GPLink -Name 'ACME-Baseline-Computers' -Target $t } }

  # --- PLANTED WEAKNESSES (see SPOILERS.md). Weak passwords predate the 14-char policy: relax it briefly. ---
  Set-ADDefaultDomainPasswordPolicy -Identity acme.local -MinPasswordLength 8
  try {
    # 1 Kerberoastable service account, weak password, backup privileges
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc_backup'")) {
      New-ADUser -Name svc_backup -SamAccountName svc_backup -Path "OU=ServiceAccounts,$root" `
        -AccountPassword (ConvertTo-SecureString 'Backup2019!' -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true -Description 'Backup service'
    }
    # always (re)apply password and enable: an earlier failed create can leave the account disabled
    Set-ADAccountPassword svc_backup -Reset -NewPassword (ConvertTo-SecureString 'Backup2019!' -AsPlainText -Force)
    Enable-ADAccount svc_backup
    Try-Ignore { Set-ADUser svc_backup -ServicePrincipalNames @{Add='MSSvc/fs01.acme.local'} }
    Try-Ignore { Add-ADGroupMember -Identity 'Backup Operators' -Members svc_backup }
    # 2 Former employee: still enabled, never-expiring password, Domain Admin
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'thale'")) {
      New-ADUser -Name 'Tom Hale (left 2025)' -SamAccountName thale -Path "OU=IT,OU=Users,$root" `
        -AccountPassword (ConvertTo-SecureString 'Spring2024!x' -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true -Description 'Left company'
    }
    Set-ADAccountPassword thale -Reset -NewPassword (ConvertTo-SecureString 'Spring2024!x' -AsPlainText -Force)
    Enable-ADAccount thale
    Try-Ignore { Add-ADGroupMember -Identity 'Domain Admins' -Members thale }
  } finally {
    Set-ADDefaultDomainPasswordPolicy -Identity acme.local -MinPasswordLength 14   # always restore
  }
  # 6 Helpdesk sits in the AI admin group
  Try-Ignore { Add-ADGroupMember -Identity 'GG-AI-Admins' -Members ewalsh }

  # --- summary (returned alongside the credentials) ---
  $users = (Get-ADUser -SearchBase $root -Filter *).Count
  $groups = (Get-ADGroup -SearchBase "OU=Groups,$root" -Filter *).Count
  [void]$creds.Add([pscustomobject]@{ user='_summary'; password="users=$users groups=$groups"; department=''; title='' })
  $creds
}

$rows = @($out | Where-Object { $_.user } | Select-Object user,password,department,title)
$summary = $rows | Where-Object { $_.user -eq '_summary' }
$rows = $rows | Where-Object { $_.user -ne '_summary' }
$rows | Export-Csv "$PSScriptRoot\acme-users.csv" -NoTypeInformation
Write-Host "Done. $($rows.Count) accounts; passwords saved to $PSScriptRoot\acme-users.csv (lab only). AD reports: $($summary.password)"
Write-Host 'Expect 16 staff + svc_ldap = 17 credentials; AD users also include svc_backup and thale (= 19 users), 10 groups.'
Write-Host 'Next: run 13-join-and-shares.ps1'
