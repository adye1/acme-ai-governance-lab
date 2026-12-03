#Requires -RunAsAdministrator
<#
 Joins FS01, WS01, WS02 to acme.local over PowerShell Direct, creates department shares on FS01,
 applies audit policy, and plants the share weaknesses (see SPOILERS.md).
 Prompts: server local Administrator password (FS01), client local labadmin password (WS01/WS02),
 and the domain Administrator password.
#>
param([string[]]$Skip = @())   # e.g. -Skip FS01 to leave machines that are already joined alone
. "$PSScriptRoot\common.ps1"
$ErrorActionPreference = 'Stop'
foreach ($n in 'FS01','WS01','WS02') {
  if ($Skip -notcontains $n -and (Get-VM $n).State -ne 'Running') { throw "$n is not running. Start it, sign in once as its local admin, then re-run." }
}
$srv  = if ($Skip -contains 'FS01') { $null } else { Get-LocalCred 'Server' }
$cli  = Get-LocalCred 'Client'
$dpw  = Read-Host 'ACME\Administrator password' -AsSecureString
$dom  = Get-DomainCred $dpw
$domCred = $dom

function Join-Box($name, $local, $ou) {
  $h = $Hosts[$name]
  Wait-VMReady $name $local
  Invoke-Command -VMName $name -Credential $local -ArgumentList $h.IP,$Prefix,$Gateway,$DcIP,$name,$Domain,$domCred,$ou -ScriptBlock {
    param($ip,$prefix,$gw,$dns,$name,$domain,$cred,$ou)
    $nic = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
    Get-NetIPAddress -InterfaceAlias $nic -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetRoute -InterfaceAlias $nic -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $nic -IPAddress $ip -PrefixLength $prefix -DefaultGateway $gw | Out-Null
    Set-DnsClientServerAddress -InterfaceAlias $nic -ServerAddresses $dns
    # wait for the network and for DNS to find the domain controller before joining
    $ok = $false
    for ($i = 0; $i -lt 24 -and -not $ok; $i++) {
      Clear-DnsClientCache
      try { Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV -ErrorAction Stop | Out-Null; $ok = $true } catch { Start-Sleep 5 }
    }
    if (-not $ok) { throw "DNS cannot find a domain controller for $domain" }
    $joined = $false
    for ($i = 0; $i -lt 3 -and -not $joined; $i++) {
      try { Add-Computer -DomainName $domain -Credential $cred -NewName $name -OUPath $ou -Force -ErrorAction Stop; $joined = $true }
      catch { if ($i -eq 2) { throw }; Start-Sleep 10 }
    }
    shutdown.exe /r /t 5 /f
  }
  Write-Host "$name joining $Domain in $ou and rebooting"
}

if ($Skip -notcontains 'FS01') { Join-Box FS01 $srv 'OU=Servers,OU=Acme,DC=acme,DC=local' }
if ($Skip -notcontains 'WS01') { Join-Box WS01 $cli 'OU=Workstations,OU=Acme,DC=acme,DC=local' }
# WS02 sits in Unmanaged: no baseline GPO applies (planted weakness)
if ($Skip -notcontains 'WS02') { Join-Box WS02 $cli 'OU=Unmanaged,OU=Acme,DC=acme,DC=local' }

Write-Host 'Waiting for reboots...'; Start-Sleep 90
Wait-VMReady FS01 $dom 15

Invoke-Command -VMName FS01 -Credential $dom -ScriptBlock {
  Import-Module SmbShare
  Install-WindowsFeature FS-FileServer | Out-Null
  $root = 'C:\Shares'   # D: on FS01 is the install DVD, not a data disk
  New-Item $root -ItemType Directory -Force | Out-Null
  foreach ($d in 'Executive','IT','Finance','HR','Sales','Support') {
    $p = Join-Path $root $d
    New-Item $p -ItemType Directory -Force | Out-Null
    $grp = "ACME\GG-$d"
    icacls $p /inheritance:r /grant "BUILTIN\Administrators:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" "${grp}:(OI)(CI)M" | Out-Null
    $ex = Get-SmbShare $d -ErrorAction SilentlyContinue
    if ($ex -and $ex.Path -ne $p) { Remove-SmbShare $d -Force; $ex = $null }   # wrong path from an earlier run
    if (-not $ex) { New-SmbShare -Name $d -Path $p -FullAccess 'Everyone' | Out-Null }  # NTFS enforces access
    "Acme $d department share" | Set-Content (Join-Path $p 'README.txt')
  }
  # Finance sample data
  "employee,salary`namorgan,250000`nflopez,140000" | Set-Content "$root\Finance\payroll-2026.csv"
  # PLANTED: 'Public' share with Everyone full control and an exposed credentials file
  $pub = Join-Path $root 'Public'; New-Item $pub -ItemType Directory -Force | Out-Null
  icacls $pub /grant 'Everyone:(OI)(CI)F' | Out-Null
  $ex = Get-SmbShare Public -ErrorAction SilentlyContinue
  if ($ex -and $ex.Path -ne $pub) { Remove-SmbShare Public -Force; $ex = $null }
  if (-not $ex) { New-SmbShare -Name Public -Path $pub -FullAccess 'Everyone' | Out-Null }
  "backup job account: ACME\svc_backup / Backup2019!  (move to vault before audit)" | Set-Content "$pub\backup-notes.txt"
  # PLANTED: all domain users may RDP to the file server
  Add-LocalGroupMember -Group 'Remote Desktop Users' -Member 'ACME\Domain Users' -ErrorAction SilentlyContinue
  Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
  Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
}

# Audit policy on all Windows hosts (feeds Wazuh)
foreach ($n in 'DC01','FS01','WS01','WS02') {
  try {
    Invoke-Command -VMName $n -Credential $dom -ScriptBlock {
      auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
      auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
      auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
      auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
      auditpol /set /subcategory:"File Share" /success:enable | Out-Null
      auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable 2>$null | Out-Null
    }
    Write-Host "$n audit policy set"
  } catch { Write-Warning "$n : $($_.Exception.Message)" }
}
Write-Host 'Done. Next: .\14-wazuh.ps1'
