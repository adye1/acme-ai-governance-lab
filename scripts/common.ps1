# Shared settings for the Acme organization lab. Dot-source: . "$PSScriptRoot\common.ps1"
$Script:Domain      = 'acme.local'
$Script:NetBios     = 'ACME'
$Script:Gateway     = '192.168.50.1'
$Script:Prefix      = 24
$Script:Hosts = @{
  DC01  = @{ IP='192.168.50.100'; Role='Server' }
  FS01  = @{ IP='192.168.50.101'; Role='Server' }
  WS01  = @{ IP='192.168.50.111'; Role='Client' }
  WS02  = @{ IP='192.168.50.112'; Role='Client' }
  WAZUH = @{ IP='192.168.50.120'; Role='Linux'  }
}
$Script:DcIP        = $Hosts.DC01.IP
$Script:BaseDN      = 'DC=acme,DC=local'

# Local admin credentials set during OS install (never stored on disk):
#   servers: built-in 'Administrator';  Windows 11 clients: local account 'labadmin'
function Get-LocalCred([string]$Role) {
  if ($Role -eq 'Server') { Get-Credential -UserName 'Administrator' -Message 'Server local Administrator password (set during install)' }
  else                    { Get-Credential -UserName 'labadmin'      -Message 'Windows 11 local labadmin password (set during install)' }
}
function Get-DomainCred([securestring]$Password) {
  New-Object pscredential("$NetBios\Administrator", $Password)
}
function Wait-VMReady([string]$Name, [pscredential]$Cred, [int]$TimeoutMin = 15) {
  $end = (Get-Date).AddMinutes($TimeoutMin)
  while ((Get-Date) -lt $end) {
    try { Invoke-Command -VMName $Name -Credential $Cred -ScriptBlock { 1 } -ErrorAction Stop | Out-Null; return } catch { Start-Sleep 10 }
  }
  throw "$Name did not become reachable over PowerShell Direct within $TimeoutMin min"
}
