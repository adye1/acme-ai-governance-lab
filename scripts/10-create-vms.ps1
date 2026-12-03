#Requires -RunAsAdministrator
<#
 Creates the Acme organization VMs on E: attached to the LabNet NAT switch (192.168.50.0/24).
 ISOs (free Microsoft evaluation media, 180 days server / 90 days Win11 Enterprise): download to F:\ISO\...
 Usage: .\10-create-vms.ps1 -ServerIso <ws2022.iso> -ClientIso <win11.iso> -UbuntuIso F:\ISO\ubuntu-24.04.5\ubuntu-24.04.5-live-server-amd64.iso
 Then install each OS by hand:
   DC01, FS01 : Windows Server 2022 *Desktop Experience*; set the Administrator password
   WS01, WS02 : Windows 11 Enterprise; at the network screen press Shift+F10, run  OOBE\BYPASSNRO , then create LOCAL
                account 'labadmin' (no Microsoft account)
   WAZUH      : Ubuntu Server; static IP 192.168.50.120/24 gw 192.168.50.1 dns 1.1.1.1; user 'adams'; OpenSSH; your SSH key
 Do NOT set IPs inside the Windows guests: the next scripts do it over PowerShell Direct.
#>
param(
  [Parameter(Mandatory)][string]$ServerIso,
  [Parameter(Mandatory)][string]$ClientIso,
  [Parameter(Mandatory)][string]$UbuntuIso
)
$ErrorActionPreference = 'Stop'
$vms = @(
  @{N='DC01';  Iso=$ServerIso; Cpu=2; Mem=4GB; Disk=60GB;  Tpm=$false},
  @{N='FS01';  Iso=$ServerIso; Cpu=2; Mem=4GB; Disk=100GB; Tpm=$false},
  @{N='WS01';  Iso=$ClientIso; Cpu=2; Mem=6GB; Disk=70GB;  Tpm=$true},
  @{N='WS02';  Iso=$ClientIso; Cpu=2; Mem=6GB; Disk=70GB;  Tpm=$true},
  @{N='WAZUH'; Iso=$UbuntuIso; Cpu=4; Mem=8GB; Disk=80GB;  Tpm=$false; Linux=$true}
)
foreach ($v in $vms) {
  if (Get-VM $v.N -ErrorAction SilentlyContinue) { Write-Host "$($v.N) exists"; continue }
  New-VM -Name $v.N -Generation 2 -MemoryStartupBytes $v.Mem -NewVHDPath "E:\Hyper-V\VHDs\$($v.N).vhdx" `
         -NewVHDSizeBytes $v.Disk -SwitchName LabNet -Path 'E:\Hyper-V\VMs' | Out-Null
  Set-VM -Name $v.N -ProcessorCount $v.Cpu -StaticMemory -CheckpointType Standard -AutomaticStartAction Nothing
  if ($v.Linux) { Set-VMFirmware -VMName $v.N -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority }
  if ($v.Tpm)   { Set-VMKeyProtector -VMName $v.N -NewLocalKeyProtector; Enable-VMTPM -VMName $v.N }
  Enable-VMIntegrationService -VMName $v.N -Name 'Guest Service Interface'
  Add-VMDvdDrive -VMName $v.N -Path $v.Iso
  Set-VMFirmware -VMName $v.N -FirstBootDevice (Get-VMDvdDrive -VMName $v.N)
}
Write-Host 'Created. Start each VM, install the OS as described at the top of this script, then run 11-build-dc.ps1'
