#Requires -RunAsAdministrator
<#
 Configures DC01 over PowerShell Direct: static IP, name, AD DS forest acme.local, DNS forwarder.
 Run after DC01's OS is installed and signed in once. Prompts for the local Administrator password.
#>
. "$PSScriptRoot\common.ps1"
$ErrorActionPreference = 'Stop'
$local = Get-LocalCred 'Server'
Wait-VMReady DC01 $local
$dsrm = Read-Host 'Directory Services Restore Mode password (can be the same as Administrator)' -AsSecureString

Invoke-Command -VMName DC01 -Credential $local -ArgumentList $DcIP,$Prefix,$Gateway,$Domain,$NetBios,$dsrm -ScriptBlock {
  param($ip,$prefix,$gw,$domain,$nb,$dsrm)
  $nic = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
  Get-NetIPAddress -InterfaceAlias $nic -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetRoute -InterfaceAlias $nic -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceAlias $nic -IPAddress $ip -PrefixLength $prefix -DefaultGateway $gw | Out-Null
  Set-DnsClientServerAddress -InterfaceAlias $nic -ServerAddresses 127.0.0.1
  if ($env:COMPUTERNAME -ne 'DC01') {
    Rename-Computer -NewName DC01 -Force
    Restart-Computer -Force
    return 'RENAMED'
  }
  Install-WindowsFeature AD-Domain-Services,DNS,GPMC,RSAT-AD-PowerShell -IncludeManagementTools | Out-Null
  Install-ADDSForest -DomainName $domain -DomainNetbiosName $nb -SafeModeAdministratorPassword $dsrm -InstallDns -Force -NoRebootOnCompletion:$false
}
Write-Host 'DC01 is promoting and will reboot (about 5 minutes). Then run 12-populate-ad.ps1'
