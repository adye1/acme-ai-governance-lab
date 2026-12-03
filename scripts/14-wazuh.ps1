#Requires -RunAsAdministrator
<#
 Installs Wazuh 4.14 all-in-one on WAZUH (192.168.50.120) over SSH, then enrolls DC01/FS01/WS01/WS02 as agents
 via PowerShell Direct. Needs: Ubuntu installed on WAZUH with OpenSSH and your SSH key (user 'adams'),
 and the Windows hosts domain-joined (13-join-and-shares.ps1).
 The Wazuh admin password is printed by the installer; it is captured to wazuh-admin.txt next to this script (lab only).
#>
param([string]$AgentVersion = '4.14.0-1')
. "$PSScriptRoot\common.ps1"
$ErrorActionPreference = 'Stop'
$wz = $Hosts.WAZUH.IP
$dpw = Read-Host 'ACME\Administrator password' -AsSecureString
$dom = Get-DomainCred $dpw

Write-Host 'Installing Wazuh server (about 10-15 minutes)...'
ssh -o StrictHostKeyChecking=accept-new "adams@$wz" "curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a 2>&1 | tee wazuh-install.log" | Tee-Object "$PSScriptRoot\wazuh-install.out"
$pwline = Select-String -Path "$PSScriptRoot\wazuh-install.out" -Pattern 'User:\s*admin' -Context 0,1 | Select-Object -First 1
if ($pwline) { $pwline.Context.PostContext, $pwline.Line | Set-Content "$PSScriptRoot\wazuh-admin.txt" }
Write-Host "Dashboard: https://$wz  (admin password in wazuh-admin.txt)"

$msi = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$AgentVersion.msi"
foreach ($n in 'DC01','FS01','WS01','WS02') {
  try {
    Invoke-Command -VMName $n -Credential $dom -ArgumentList $msi,$wz,$n -ScriptBlock {
      param($msi,$mgr,$name)
      $f = "$env:TEMP\wazuh-agent.msi"
      Invoke-WebRequest $msi -OutFile $f -UseBasicParsing
      Start-Process msiexec.exe -Wait -ArgumentList "/i `"$f`" /q WAZUH_MANAGER=$mgr WAZUH_AGENT_NAME=$name"
      Start-Service WazuhSvc
    }
    Write-Host "$n agent installed"
  } catch { Write-Warning "$n : $($_.Exception.Message)" }
}
Write-Host 'Verify in the dashboard (Agents) that 4 agents are Active. Then run the AD attack/detect exercises in README.md.'
