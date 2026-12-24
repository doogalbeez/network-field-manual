#requires -Version 5.1
# NetKit 4.0.1 | Run Get-NetKit.cmd for the menu, or see README.txt.
[CmdletBinding()]
param(
  [string]$Root,
  [ValidateSet('Essential','Enterprise','Recovery','Complete','Installed')]
  [string]$Profile='Essential',
  [string[]]$Only,[switch]$List,[switch]$Verify,[switch]$Force,[switch]$IncludeIsos,
  [switch]$Check,[switch]$Update,[switch]$Inventory,[switch]$Menu,
  [switch]$Cleanup,[switch]$Apply,[string]$SyncTo,[switch]$Preview,[switch]$Watch,[switch]$ExportDrivers,[switch]$ImportSysinternals,[string]$ImportTool,[string]$SourcePath
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
# Resolve once after parameter binding, including Windows PowerShell -File calls.
$entryScript=$PSCommandPath
if ([string]::IsNullOrWhiteSpace($entryScript)) { $entryScript=$MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($entryScript)) { throw 'Run the saved Get-NetKit.ps1 file or Get-NetKit.cmd, not a pasted selection.' }
$kitHome=[IO.Path]::GetDirectoryName($entryScript)
if ([string]::IsNullOrWhiteSpace($kitHome)) { throw 'Cannot locate the NetKit folder. Extract the ZIP before launching.' }
if ([string]::IsNullOrWhiteSpace($Root)) { $Root=$kitHome }
if ($PSBoundParameters.ContainsKey('SyncTo') -and [string]::IsNullOrWhiteSpace($SyncTo)) { throw 'Select a USB destination, for example -SyncTo E:\.' }
function Format-KitError($failure) {
  $where=$failure.InvocationInfo.ScriptLineNumber
  "Get-NetKit.ps1 line $where - $($failure.Exception.Message)"
}
trap {
  Write-Host (Format-KitError $_) -ForegroundColor Red
  exit 1
}
$baseItem=Get-Item -LiteralPath $Root -Force
if (!$baseItem.PSIsContainer -or $baseItem.PSProvider.Name -ne 'FileSystem') { throw 'Choose an existing filesystem folder.' }
$Root=$baseItem.FullName
# powershell.exe -File passes A,B as one string, so split it here.
$Only=@($Only -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($Verify -and $Force) { throw 'Use -Verify or -Force separately.' }
$UA='NetKit/4.0.1 (Windows; portable diagnostics)'
$curlPath=if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\curl.exe' }
$catalog=New-Object 'System.Collections.Generic.List[object]'
$Manual=New-Object 'System.Collections.Generic.List[string]'
$docs=Join-Path $Root 'Docs'

function New-Folder($Path) { [void][IO.Directory]::CreateDirectory($Path) }

function Save-Url([string]$Url,[string]$OutFile) {
  if (([uri]$Url).Scheme -ne 'https') { throw 'HTTPS required' }
  Write-Host "  GET $(([uri]$Url).GetLeftPart([UriPartial]::Path))"
  if ($curlPath -and (Test-Path -LiteralPath $curlPath)) {
    & $curlPath -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 20 --speed-limit 512 --speed-time 90 --retry 2 -A $UA -o $OutFile $Url
    if ($LASTEXITCODE) { throw "curl exit $LASTEXITCODE" }
  } else {
    Invoke-WebRequest -UseBasicParsing -Uri $Url -UserAgent $UA -TimeoutSec 1800 -OutFile $OutFile
  }
  if (!(Get-Item -LiteralPath $OutFile).Length) { throw 'Empty response' }
}

function Get-Links($PageUrl) {
  $r=Invoke-WebRequest -UseBasicParsing -Uri $PageUrl -UserAgent $UA -TimeoutSec 45
  foreach ($m in [regex]::Matches($r.Content,'(?i)href\s*=\s*["'']([^"'']+)["'']')) {
    try { $link=[uri]::new([uri]$PageUrl,[Net.WebUtility]::HtmlDecode($m.Groups[1].Value)) } catch { continue }
    if ($link.Scheme -eq 'https') { $link.AbsoluteUri }
  }
}
function Get-VersionKey([string]$s) {
  $m = [regex]::Match($s, '(\d+(?:\.\d+)+)')
  if ($m.Success) { try { return [version]$m.Groups[1].Value } catch {} }
  return [version]'0.0'
}

function Find-Link([string]$PageUrl, [string[]]$Patterns) {
  $links = Get-Links $PageUrl
  foreach ($p in $Patterns) {
    $hit = $links | Where-Object { $_ -match $p } | Sort-Object { Get-VersionKey ($_ -split '/')[-1] } -Descending | Select-Object -First 1
    if ($hit) { return $hit }
  }
  throw "No link matching [$($Patterns -join ' | ')] on $PageUrl"
}

function Find-GitHubAsset([string]$Repo, [string[]]$Patterns) {
  $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -UserAgent $UA -TimeoutSec 45
  foreach ($p in $Patterns) {
    $a = $rel.assets | Where-Object { $_.name -match $p } | Select-Object -First 1
    if ($a) {
      if ($a.digest -match "^sha256:([a-f0-9]{64})$") { $expected[$a.browser_download_url]=$Matches[1] }
      return $a.browser_download_url
    }
  }
  throw "No asset in $Repo $($rel.tag_name) matched [$($Patterns -join ' | ')]. Assets: $(($rel.assets.name) -join ', ')"
}

function Add-Package {
  param($Name,$Dest,[scriptblock]$Resolve,$Mode='Extract',$ManualUrl)
  $catalog.Add([pscustomobject]@{Id=($Dest -split '\\')[-1];Name=$Name;Dest=$Dest;Resolve=$Resolve;Mode=$Mode;Page=$ManualUrl})
}
# ---------------------------------------------------------------- Console / SSH
Add-Package -Name 'Tera Term (portable)' -Dest 'Tools\Console\TeraTerm' -ManualUrl 'https://github.com/TeraTermProject/teraterm/releases' -Resolve {
  Find-GitHubAsset 'TeraTermProject/teraterm' @('(?i)teraterm.*x64.*\.zip$','(?i)teraterm.*amd64.*\.zip$','(?i)teraterm-[\d.]+\.zip$')
}
Add-Package -Name 'PuTTY / plink / pscp / psftp' -Dest 'Tools\Console\PuTTY' -Mode Copy -ManualUrl 'https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html' -Resolve {
  'putty.exe','plink.exe','pscp.exe','psftp.exe' | ForEach-Object { "https://the.earth.li/~sgtatham/putty/latest/w64/$_" }
}
Add-Package -Name 'MobaXterm Home (portable)' -Dest 'Tools\Console\MobaXterm' -ManualUrl 'https://mobaxterm.mobatek.net/download-home-edition.html' -Resolve {
  Find-Link 'https://mobaxterm.mobatek.net/download-home-edition.html' @('(?i)MobaXterm_Portable_v[\d.]+\.zip$')
}

# ---------------------------------------------------------------- Transfer
Add-Package -Name 'WinSCP (portable)' -Dest 'Tools\Transfer\WinSCP' -ManualUrl 'https://winscp.net/eng/downloads.php' -Resolve {
  # winscp.net links to an interstitial page that holds the real file link
  $page = Find-Link 'https://winscp.net/eng/downloads.php' @('(?i)^https://winscp\.net/download/WinSCP-[\d.]+-Portable\.zip(?:/download)?$')
  Find-Link $page @('(?i)^https://(?:cdn\.)?winscp\.net/(?:download/)?files/.*WinSCP-[\d.]+-Portable\.zip(?:\?.*)?$')
}
Add-Package -Name 'Tftpd64' -Dest 'Tools\Transfer\Tftpd64' -ManualUrl 'https://github.com/PJO2/tftpd64/releases' -Resolve {
  Find-GitHubAsset 'PJO2/tftpd64' @('(?i)tftpd64.*portable.*\.zip$','(?i)tftpd64.*\.zip$')
}

# ---------------------------------------------------------------- Discovery
Add-Package -Name 'Advanced IP Scanner (use "Run", not install)' -Dest 'Tools\Discovery\AdvancedIPScanner' -Mode Copy -ManualUrl 'https://www.advanced-ip-scanner.com/' -Resolve {
  Find-Link 'https://www.advanced-ip-scanner.com/' @('(?i)^https://download\.advanced-ip-scanner\.com/.+\.exe$')
}

# ---------------------------------------------------------------- Perf / path
Add-Package -Name 'iPerf3 (ar51an Windows build)' -Dest 'Tools\Perf\iperf3' -ManualUrl 'https://github.com/ar51an/iperf3-win-builds/releases' -Resolve {
  Find-GitHubAsset 'ar51an/iperf3-win-builds' @('iperf.*win64\.zip$','(?i)iperf.*x64.*\.zip$','(?i)iperf.*\.zip$')
}
Add-Package -Name 'WinMTR Redux' -Dest 'Tools\Perf\WinMTR' -ManualUrl 'https://github.com/White-Tiger/WinMTR/releases' -Resolve {
  Find-GitHubAsset 'White-Tiger/WinMTR' @('(?i)winmtr.*\.zip$','(?i)winmtr.*\.exe$')
}

# ---------------------------------------------------------------- DNS / DHCP
Add-Package -Name 'dhcptest' -Dest 'Tools\DNS-DHCP\dhcptest' -Mode Copy -ManualUrl 'https://github.com/CyberShadow/dhcptest/releases' -Resolve {
  Find-GitHubAsset 'CyberShadow/dhcptest' @('(?i)win64.*\.exe$','(?i)\.exe$')
}

# ---------------------------------------------------------------- NirSoft (individual tools; NirLauncher zip is password-protected)
$nirFiles=[ordered]@{DNSDataView='dnsdataview';USBDeview='usbdeview-x64';CurrPorts='cports-x64';WifiInfoView='wifiinfoview';NetworkInterfacesView='networkinterfacesview-x64';WirelessNetWatcher='wnetwatcher'}
foreach ($key in $nirFiles.Keys) {
  Add-Package -Name "NirSoft $key" -Dest "Tools\NirSoft\$key" -ManualUrl 'https://www.nirsoft.net/network_tools.html' -Resolve {
    "https://www.nirsoft.net/utils/$($nirFiles[$item.Id]).zip"
  }
}

# ---------------------------------------------------------------- Sysinternals
Add-Package -Name 'Sysinternals Suite' -Dest 'Tools\Sysinternals' -ManualUrl 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite' -Resolve {
  'https://download.sysinternals.com/files/SysinternalsSuite.zip'
}

Add-Package -Name 'PsPing x64' -Dest 'Tools\Perf\PsPing' -Mode Copy -ManualUrl 'https://learn.microsoft.com/en-us/sysinternals/downloads/psping' -Resolve {
  'https://live.sysinternals.com/psping64.exe'
}
Add-Package -Name 'TCPView' -Dest 'Tools\Perf\TCPView' -ManualUrl 'https://learn.microsoft.com/en-us/sysinternals/downloads/tcpview' -Resolve {
  'https://download.sysinternals.com/files/TCPView.zip'
}

# ---------------------------------------------------------------- Capture (Wireshark Portable is a PortableApps installer: run it once, point it at this folder)
Add-Package -Name 'Wireshark Portable (.paf.exe)' -Dest 'Tools\Capture\Wireshark' -Mode Copy -ManualUrl 'https://www.wireshark.org/download.html' -Resolve {
  Find-Link 'https://www.wireshark.org/download/win64/' @('(?i)WiresharkPortable64_[\d.]+\.paf\.exe$')
}

# ---------------------------------------------------------------- SNMP
Add-Package -Name 'iReasoning MIB Browser (free)' -Dest 'Tools\SNMP\iReasoning' -ManualUrl 'https://www.ireasoning.com/downloadmibbrowserfree.php' -Resolve {
  Find-Link 'https://www.ireasoning.com/downloadmibbrowserfree.php' @('(?i)mibbrowser.*\.zip$')
}

# ---------------------------------------------------------------- Admin-only installers
Add-Package -Name 'Npcap installer' -Dest 'Installers\Npcap' -Mode Copy -ManualUrl 'https://npcap.com/#download' -Resolve {
  Find-Link 'https://npcap.com/' @('(?i)npcap\.com/dist/npcap-[\d.]+\.exe$')
}
Add-Package -Name 'Nmap installer' -Dest 'Installers\Nmap' -Mode Copy -ManualUrl 'https://nmap.org/download.html' -Resolve {
  Find-Link 'https://nmap.org/download.html' @('(?i)nmap\.org/dist/nmap-[\d.]+-setup\.exe$')
}

# ---------------------------------------------------------------- Console cable drivers
Add-Package -Name 'Silicon Labs CP210x driver' -Dest 'Drivers\CP210x' -Mode Copy -ManualUrl 'https://www.silabs.com/developers/usb-to-uart-bridge-vcp-drivers' -Resolve {
  'https://www.silabs.com/documents/public/software/CP210x_Universal_Windows_Driver.zip'
}
Add-Package -Name 'FTDI VCP driver' -Dest 'Drivers\FTDI' -Mode Copy -ManualUrl 'https://ftdichip.com/drivers/vcp-drivers/' -Resolve {
  Find-Link 'https://ftdichip.com/drivers/vcp-drivers/' @('(?i)CDM.*Setup.*\.(zip|exe)$','(?i)CDM.*WHQL.*\.zip$','(?i)CDM.*\.zip$')
}

# Known manual-only items
$Manual.Add('Cisco USB Console Driver 3.1 (Cisco.com login)  ->  https://software.cisco.com/download/home/282774222/type/282855122/release/3.1  (save into Drivers\Cisco-USB-Console)')
$Manual.Add('Prolific PL2303 driver  ->  https://www.prolific.com.tw  (save into Drivers\Prolific)')
$Manual.Add('WCH CH340/CH341 driver  ->  https://www.wch-ic.com/downloads/CH341SER_EXE.html  (save into Drivers\CH340)')

function Get-IsoSource($Url,$ChecksumUrl) {
  $leaf=([uri]$Url).Segments[-1]
  $sum=Join-Path $stage 'SHA256.txt'
  Save-Url $ChecksumUrl $sum
  $pattern='(?im)^[ \t]*([a-f0-9]{64})[ \t]+\*?(?:\./)?'+[regex]::Escape($leaf)+'\s*$'
  $data=[IO.File]::ReadAllText($sum)
  if ($data -match $pattern) { $expected[$Url]=$Matches[1] }
  elseif ($ChecksumUrl.EndsWith("$leaf.sha256") -and $data.Trim() -match '^([a-f0-9]{64})$') { $expected[$Url]=$Matches[1] }
  else { throw "Missing exact SHA256 for $leaf" }
  $Url
}
Add-Package -Name 'SystemRescue' -Dest 'Networking\SystemRescue' -Mode Iso -ManualUrl 'https://www.system-rescue.org/Download/' -Resolve {
  $links=@(Get-Links 'https://www.system-rescue.org/Download/')
  $url=$links | Where-Object { $_ -match '^https://[\w.-]+\.system-rescue\.org/.*/?systemrescue-[\d.]+-amd64\.iso$' } | Select-Object -First 1
  if (!$url) { throw 'No direct SystemRescue ISO found' }
  $leaf=([uri]$url).Segments[-1]
  $sha=$links | Where-Object { $_.EndsWith("/$leaf.sha256") } | Select-Object -First 1
  if (!$sha) { throw 'Missing SystemRescue checksum link' }
  Get-IsoSource $url $sha
}
Add-Package -Name 'Kali Live' -Dest 'Networking\Kali' -Mode Iso -ManualUrl 'https://www.kali.org/get-kali/#kali-live' -Resolve {
  $url=Find-Link 'https://cdimage.kali.org/current/' @('/kali-linux-[\d.]+[a-z]?-live-amd64\.iso$')
  Get-IsoSource $url 'https://cdimage.kali.org/current/SHA256SUMS'
}

function Test-Package($Path) {
  $manifest=Join-Path $Path 'NetKit.json'
  if (!(Test-Path -LiteralPath $manifest -PathType Leaf)) { return 'Missing package or manifest' }
  $meta=Get-Content -Raw -LiteralPath $manifest -Encoding UTF8 | ConvertFrom-Json
  if ($meta.Id -ne $item.Id -or !$meta.Files -or !$meta.Sources) { return 'Invalid manifest' }
  foreach ($record in $meta.Files) {
    $rel=$record.Path
    if (!$rel -or $rel -match '(^[\\/]|:|(^|[\\/])\.\.([\\/]|$))') { throw 'Invalid manifest path' }
    $file=Join-Path $Path $rel
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { return "Missing $rel" }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $record.Hash) { return "Changed $rel" }
  }
}

function Get-FileRecord($File,$Folder,$KnownHash) {
  $status=''; $signer=''
  if ($File.Extension -match '^\.(exe|sys|dll|msi|ps1)$' -and $env:OS -eq 'Windows_NT') {
    $sig=Get-AuthenticodeSignature -LiteralPath $File.FullName
    $status=[string]$sig.Status
    $signer=$sig.SignerCertificate.Subject
    if ($status -eq 'HashMismatch') { throw "Signature mismatch on $($File.Name)" }
    if ($status -ne 'Valid') { Write-Warning "$($File.Name) signature: $status" }
  }
  if (!$KnownHash) { $KnownHash=(Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash }
  [pscustomobject]@{Path=$File.FullName.Substring($Folder.Length+1);Hash=$KnownHash;Signature=$status;Signer=$signer}
}

function New-Package($item,$stage,$payload) {
  $known=@{}
  if (!$urls) { $urls=@(& $item.Resolve) }
  if (!$urls.Count) { throw 'No matching downloads' }
  $sources=foreach ($url in $urls) {
    $leaf=([uri]$url).Segments[-1]
    if ($ImportTool -and $localSource.Extension -eq '.exe') { $leaf=$localSource.Name }
    if ($leaf -notmatch '^[a-z0-9_][a-z0-9._+% ()-]*\.(zip|exe|iso)$') { throw "Unsupported filename $leaf" }
    $ext=[IO.Path]::GetExtension($leaf)
    if (($item.Mode -eq 'Iso') -ne ($ext -eq '.iso')) { throw 'Unexpected file type' }
    $temp=Join-Path $stage $leaf
    if ($ImportSysinternals -or $ImportTool) {
      if ($localSource -is [IO.DirectoryInfo]) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::CreateFromDirectory($localSource.FullName,$temp)
      } else { [IO.File]::Copy($localSource.FullName,$temp) }
    } else { Save-Url $url $temp }
    $hash=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash
    if ($expected[$url] -and $hash -ne $expected[$url]) { throw "SHA256 mismatch on $leaf" }
    if ($ext -eq '.iso' -and !$expected[$url]) { throw 'Missing ISO hash' }
    if ($ext -eq '.exe') {
      $stream=[IO.File]::OpenRead($temp)
      try { if ($stream.ReadByte() -ne 77 -or $stream.ReadByte() -ne 90) { throw "Invalid EXE $leaf" } }
      finally { $stream.Dispose() }
    }
    if ($ext -eq '.zip') {
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $archive=[IO.Compression.ZipFile]::OpenRead($temp)
      try {
        if (!$archive.Entries.Count) { throw 'Empty archive' }
        foreach ($entry in $archive.Entries) {
          if ($entry.FullName -match '(^[\\/]|:|(^|[\\/])\.\.([\\/]|$))') { throw 'Unsafe ZIP path' }
        }
      } finally { $archive.Dispose() }
      if ($item.Mode -eq 'Extract' -or $ImportTool) { [IO.Compression.ZipFile]::ExtractToDirectory($temp,$payload) }
    }
    if ($ext -ne '.zip' -or ($item.Mode -ne 'Extract' -and !$ImportTool)) { $known[$leaf]=$hash; [IO.File]::Move($temp,(Join-Path $payload $leaf)) }
    [pscustomobject]@{Url=([uri]$url).GetLeftPart([UriPartial]::Path);SHA256=$hash;MatchedSourceHash=[bool]$expected[$url]}
  }
  $files=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Force)
  if (!$files.Count) { throw 'No files extracted' }
  if ($item.Mode -eq 'Extract' -and !($files.Extension -match '^\.(exe|jar|bat|cmd)$')) { throw 'No application found inside archive' }
  if ($ImportSysinternals) {
    if ($files.Name -contains 'NetKit.json') { throw 'Found an existing manifest. Use a clean suite folder or ZIP.' }
    foreach ($pattern in '^psping(64|64a)?\.exe$','^tcpview(64|64a)?\.exe$','^procexp(64|64a)?\.exe$') {
      if (!($files.Name -match $pattern)) { throw 'Expected PsPing, TCPView and Process Explorer. Check that this is the full Sysinternals Suite.' }
    }
    $sources | Add-Member -NotePropertyName Origin -NotePropertyValue 'Manual'
  }
  if ($ImportTool) {
    if ($files.Name -contains 'NetKit.json' -or !($files.Name -match $portable[$item.Id])) { throw "Expected a clean, extracted $ImportTool portable application." }
    if ($item.Id -eq 'PuTTY') {
      foreach ($part in 'putty.exe','plink.exe','pscp.exe','psftp.exe') {
        if ($files.Name -notcontains $part) { throw "NetKit PuTTY requires $part. Select the whole folder." }
      }
    }
    foreach ($exe in $files | Where-Object { $_.Name -match $portable[$item.Id] }) {
      $stream=[IO.File]::OpenRead($exe.FullName)
      try { if ($stream.ReadByte() -ne 77 -or $stream.ReadByte() -ne 90) { throw 'Invalid executable header.' } }
      finally { $stream.Dispose() }
    }
    $sources.Url=$null
    $sources | Add-Member -NotePropertyName Origin -NotePropertyValue 'Manual'
  }
  $records=@(foreach ($file in $files) { Get-FileRecord $file $payload $known[$file.Name] })
  $version=Get-VersionKey (([uri]$urls[0]).AbsolutePath)
  if ($version -eq [version]'0.0') {
    $version=($files | Where-Object Extension -eq '.exe' | Select-Object -First 1).VersionInfo.ProductVersion
  }
  if ($ImportTool -and !$version) {
    $guess=Get-VersionKey $localSource.Name
    if ($guess -gt [version]'0.0') { $version=$guess }
  }
  if ($item.Id -eq 'Sysinternals') { $version='Mixed' }
  [pscustomobject]@{Id=$item.Id;Version=[string]$version;BuiltUtc=[datetime]::UtcNow.ToString('o');Sources=@($sources);Files=$records} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $payload 'NetKit.json') -Encoding UTF8
}

function Update-Package($item,$target,$urls,$expected) {
  $token=[guid]::NewGuid().ToString('N')
  $stage=Join-Path $Root ".staging-$token"
  $payload=Join-Path $stage 'payload'
  if ($item.Mode -eq 'Iso' -and $item.Id -eq 'Kali' -and $env:OS -eq 'Windows_NT') {
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Root))
    if ($drive.DriveFormat -eq 'FAT32') { throw 'Use an exFAT or NTFS data volume for large ISOs.' }
  }
  try {
    New-Folder $payload
    if ($copyFrom) {
      $manifest=Join-Path $copyFrom 'NetKit.json'
      $meta=Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
      foreach ($record in $meta.Files) {
        $outPath=Join-Path $payload $record.Path
        New-Folder ([IO.Path]::GetDirectoryName($outPath))
        [IO.File]::Copy((Join-Path $copyFrom $record.Path),$outPath)
      }
      [IO.File]::Copy($manifest,(Join-Path $payload 'NetKit.json'))
      $issue=Test-Package $payload
      if ($issue) { throw $issue }
    } else { New-Package $item $stage $payload }
    New-Folder ([IO.Path]::GetDirectoryName($target))
    $backup=$null
    if (Test-Path -LiteralPath $target) {
      $backup=Join-Path $Root "Backups\$($item.Id)-$(Get-Date -Format yyyyMMdd-HHmmss)-$($token.Substring(0,6))"
      New-Folder ([IO.Path]::GetDirectoryName($backup))
      [IO.Directory]::Move($target,$backup)
      Write-Host "  Previous copy: $backup"
    }
    try { [IO.Directory]::Move($payload,$target) }
    catch {
      if ($backup) { [IO.Directory]::Move($backup,$target) }
      throw
    }
  } finally {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Continue }
  }
}


$notes=@{
  TeraTerm='Serial console and SSH terminal for routers and switches.'
  PuTTY='PuTTY terminal, Plink command line, PSCP copy and PSFTP transfer.'
  MobaXterm='Portable Home edition with tabbed remote sessions. Check license terms.'
  WinSCP='Graphical file transfer for configs and support logs.'
  Tftpd64='Transfer firmware via TFTP. Keep DHCP off on production LANs.'
  AdvancedIPScanner='Device inventory on authorized networks. Choose Run if offered.'
  iperf3='LAN throughput. Requires a second endpoint running iperf3.'
  WinMTR='Repeated path measurements. Intermediate hop loss alone can mislead.'
  dhcptest='Inspect DHCP replies and compare offers from DHCP servers.'
  CurrPorts='Local ports and associated processes.'
  WifiInfoView='Nearby Wi-Fi channels and signal. Needs working WLAN support.'
  NetworkInterfacesView='Adapter details and configuration history on the running OS.'
  WirelessNetWatcher='Local network device inventory. Results depend on network visibility.'
  Sysinternals='Full suite including PsPing and TCPView.'
  Wireshark='Extract the portable installer before traveling. Live capture needs a driver.'
  iReasoning='MIB Browser for authorized SNMP status checks. Test Java availability.'
  Npcap='Windows packet capture driver installer. Requires suitable privileges.'
  Nmap='Windows installer for authorized network inventory. Requires setup.'
  CP210x='Silicon Labs USB serial driver archive. Extract before installation.'
  FTDI='Virtual COM port driver package. May be a ZIP or setup program.'
  DNSDataView='Compare DNS answers and records.'
  USBDeview='Identify USB hardware and serial adapters.'
  PsPing='Test latency to a known service.'
  TCPView='Inspect local connections by process.'
  SystemRescue='Linux recovery and hardware checks.'
  Kali='Optional Linux live environment.'
}
$basic='PuTTY','iperf3','WinMTR','dhcptest','DNSDataView','USBDeview','WifiInfoView','NetworkInterfacesView','PsPing','TCPView'
$enterprise=$basic+@('TeraTerm','WinSCP','Tftpd64','CurrPorts','Wireshark','Npcap','iReasoning','CP210x','FTDI')
$recovery='USBDeview','NetworkInterfacesView','CP210x','FTDI','PuTTY','SystemRescue'
foreach ($item in $catalog) {
  $sets=@('Complete')
  if ($item.Id -in $basic) { $sets+='Essential' }
  if ($item.Id -in $enterprise) { $sets+='Enterprise' }
  if ($item.Id -in $recovery) { $sets+='Recovery' }
  $item | Add-Member -NotePropertyName Profiles -NotePropertyValue $sets
}
function Get-Selection {
  foreach ($item in $catalog) {
    if ($Only) { if ($Only -contains $item.Id) { $item }; continue }
    if ($IncludeIsos -and $item.Mode -eq 'Iso') { $item; continue }
    if ($Profile -in $item.Profiles -or ($Profile -eq 'Installed' -and (Test-Path -LiteralPath (Join-Path $Root $item.Dest)))) { $item }
  }
}

function Find-Suite($Root) {
  foreach ($name in 'Tools\Sysinternals','Tools\SysinternalsSuite','Tools\Sysinternals Suite','Tools') {
    $dir=Join-Path $Root $name
    if (!(Test-Path -LiteralPath $dir -PathType Container)) { continue }
    Assert-PlainPath $dir
    foreach ($file in Get-ChildItem -LiteralPath $dir -File) {
      if ($file.Name -match '^SysinternalsSuite( \(\d+\))?\.zip$') { return $file }
    }
    if ($name -ne 'Tools') {
      Assert-Tree $dir
      $exe=Get-ChildItem -LiteralPath $dir -File -Recurse | Where-Object Name -match '^psping(64|64a)?\.exe$' | Select-Object -First 1
      if ($exe) { return $exe.Directory }
    }
  }
}
function Import-Suite {
  $item=$catalog | Where-Object Id -eq 'Sysinternals'
  $target=Join-Path $Root $item.Dest
  Assert-PlainPath (Join-Path $Root 'Tools')
  Assert-PlainPath $target
  if (Test-Path -LiteralPath (Join-Path $target 'NetKit.json')) {
    $issue=Test-Package $target
    if ($issue) { throw "Already managed. Verify your files before repair. $issue" }
    Write-Host 'Sysinternals is already registered.'
  } else {
    $localSource=Find-Suite $Root
    if (!$localSource) { throw 'Put SysinternalsSuite.zip or the extracted SysinternalsSuite folder inside NetKit\Tools, then retry.' }
    Assert-PlainPath $localSource.FullName
    Write-Host "Importing $($localSource.FullName)"
    Update-Package $item $target $null @{}
    $issue=Test-Package $target
    if ($issue) { throw $issue }
    Write-Host 'Sysinternals registered and verified.' -ForegroundColor Green
  }
  Export-Guide $Root
}
# Known portable executable and archive names. A match is a candidate only.
$portable=@{
  MobaXterm='^MobaXterm(?:[_ .-](?:(Portable|Personal|Home)[_ .-]?)?v?[\d.]+)?(?: \(\d+\))?\.exe$'
  PuTTY='^putty\.exe$'
  TeraTerm='^ttermpro\.exe$'
  WinSCP='^winscp\.exe$'
  Tftpd64='^tftpd64\.exe$'
  iperf3='^iperf3\.exe$'
  WinMTR='^winmtr(?:64)?\.exe$'
  dhcptest='^dhcptest.*\.exe$'
  DNSDataView='^dnsdataview\.exe$'
  USBDeview='^usbdeview\.exe$'
  CurrPorts='^cports\.exe$'
  NetworkInterfacesView='^networkinterfacesview\.exe$'
  WifiInfoView='^wifiinfoview\.exe$'
  WirelessNetWatcher='^wnetwatcher\.exe$'
  TCPView='^tcpview(?:64)?\.exe$'
  PsPing='^psping(?:64)?\.exe$'
}
function Find-ManualCopies($Root) {
  $tools=Join-Path $Root 'Tools'
  if (!(Test-Path -LiteralPath $tools)) { return }
  $pending=New-Object 'System.Collections.Generic.Stack[string]'
  $pending.Push($tools)
  while ($pending.Count) {
    $dir=$pending.Pop()
    if (((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Test-Path -LiteralPath (Join-Path $dir 'NetKit.json')) -or
        ([IO.Path]::GetFileName($dir) -match '^Sysinternals( ?Suite)?$')) { continue }
    foreach ($file in Get-ChildItem -LiteralPath $dir -Force) {
      if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($file.PSIsContainer) { $pending.Push($file.FullName); continue }
      if ($file.Extension -notin '.zip','.exe') { continue }
      foreach ($id in $portable.Keys) {
        $prefix=if ($nirFiles.Contains($id)) { $nirFiles[$id] -replace '-x64$','' } else { $id }
        if (($file.Name -match $portable[$id]) -or ($file.Extension -eq '.zip' -and
            ($file.BaseName -match ('^'+[regex]::Escape($prefix)+'(?:[._ (0-9-]|$)') -or ($id -eq 'iperf3' -and $file.Name -match '^iperf-')))) {
          [pscustomobject]@{Id=$id;Path=$file.FullName}
          break
        }
      }
    }
  }
}
function Import-Portable {
  $item=$catalog | Where-Object Id -eq $ImportTool
  if (!$portable.ContainsKey($ImportTool)) { throw "Unsupported portable tool. Supported IDs: $($portable.Keys -join ', ')" }
  $target=Join-Path $Root $item.Dest
  Assert-PlainPath (Join-Path $Root 'Tools')
  Assert-PlainPath ([IO.Path]::GetDirectoryName($target))
  Assert-Tree $target
  if (Test-Path -LiteralPath (Join-Path $target 'NetKit.json')) {
    throw "Already managed. Verify with -Only $ImportTool -Verify. Import will not replace an existing baseline."
  }
  if (!$SourcePath) {
    $found=@(Find-ManualCopies $Root | Where-Object Id -eq $ImportTool)
    if ($found.Count -ne 1) { throw 'Specify one ZIP, executable or dedicated folder using -SourcePath.' }
    $SourcePath=$found[0].Path
  }
  if ([string]::IsNullOrWhiteSpace($SourcePath)) { throw 'Select a local archive, application or folder.' }
  $localSource=Get-Item -LiteralPath $SourcePath
  Assert-PlainPath $localSource.FullName
  if ($localSource.PSIsContainer) {
    Assert-Tree $localSource.FullName
    $sep=[IO.Path]::DirectorySeparatorChar
    if (($Root.TrimEnd($sep)+$sep).StartsWith($localSource.FullName.TrimEnd($sep)+$sep,[StringComparison]::OrdinalIgnoreCase)) { throw 'Select a dedicated application folder.' }
    $leaf='local.zip'
  } elseif ($localSource.Extension -eq '.zip') { $leaf='local.zip' }
  elseif ($localSource.Name -match $portable[$item.Id]) { $leaf=$localSource.Name }
  else { throw 'Select a ZIP, dedicated folder or matching executable.' }
  Write-Host "Importing $($localSource.FullName) into $target"
  Update-Package $item $target @("file:///$([uri]::EscapeDataString($leaf))") @{}
  $issue=Test-Package $target
  if ($issue) { throw $issue }
  Write-Host "$($item.Id) registered and verified." -ForegroundColor Green
  Export-Guide $Root
}

function Get-ManualPath {
  $sibling=Join-Path ([IO.Path]::GetDirectoryName($kitHome)) 'Manual\index.html'
  if (Test-Path -LiteralPath $sibling -PathType Leaf) { return $sibling }
  $local=Join-Path $kitHome 'index.html'
  if (Test-Path -LiteralPath $local -PathType Leaf) { return $local }
}
function Write-LinkedManual($Root,$rows) {
  $json=ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress
  $json | Set-Content -LiteralPath (Join-Path $Root 'Docs\Inventory.json') -Encoding UTF8
  $template=Get-ManualPath
  if (!$template) { return }
  $page=[IO.File]::ReadAllText($template)
  $start='<script type="application/json" id="kit-data">'
  $i=$page.IndexOf($start,[StringComparison]::Ordinal)
  if ($i -lt 0) { Write-Warning 'Update Manual/index.html to link the inventory.'; return }
  $i+=$start.Length
  $end=$page.IndexOf('</script>',$i,[StringComparison]::Ordinal)
  if ($end -lt 0) { throw 'Incomplete manual template.' }
  $dest=Join-Path $Root 'index.html'
  if ((Test-Path -LiteralPath $dest) -and !([IO.File]::ReadAllText($dest).Contains('<title>Network Field Manual</title>'))) { throw "Unrelated index.html found at $dest" }
  $tmp=Join-Path $Root ('.manual-'+[guid]::NewGuid().ToString('N')+'.tmp')
  try {
    [IO.File]::WriteAllText($tmp,($page.Substring(0,$i)+$json.Replace('<','\u003c')+$page.Substring($end)))
    Copy-Checked $tmp $dest
  } finally { [IO.File]::Delete($tmp) }
}

function Export-Guide($Root) {
  $folder=Join-Path $Root 'Docs'
  New-Folder $folder
  $manualFound=@(Find-ManualCopies $Root)
  $rows=foreach ($item in $catalog) {
    $path=Join-Path $Root $item.Dest
    $meta=$null
    $state='Absent'
    if (Test-Path -LiteralPath $path) {
      try {
        $issue=Test-Package $path
        if ($issue) { $state=$issue }
        else {
          $meta=Get-Content -LiteralPath (Join-Path $path 'NetKit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
          $state='Intact'
        }
      } catch { $state='Unreadable' }
    }
    if ($item.Id -eq 'Sysinternals' -and $state -in 'Absent','Missing package or manifest') {
      if (Find-Suite $Root) { $state='Manual copy found - press S in manager' }
    }
    if ($state -in 'Absent','Missing package or manifest' -and $item.Id -in $manualFound.Id) { $state='Manual copy found - press M in manager' }
    $access=switch ($item.Id) {
      {$_ -in 'CP210x','FTDI','Nmap','Npcap'} { 'Admin for setup' }
      {$_ -in 'SystemRescue','Kali'} { 'Boot image' }
      Wireshark { 'Driver for live capture' }
      default { 'Varies by feature' }
    }
    $date=if ($meta.BuiltUtc) { ([datetime]$meta.BuiltUtc).ToUniversalTime().ToString('yyyy-MM-dd') } else { '-' }
    $ver=if ($meta.Version) { $meta.Version } else { '-' }
    [pscustomobject]@{Tool=$item.Id;Status=$state;Purpose=$notes[$item.Id];Version=$ver;BuiltUTC=$date;Access=$access;Folder=$item.Dest;Profiles=$item.Profiles -join ', ';Source=$item.Page}
  }
  Write-LinkedManual $Root $rows
  $rows | Export-Csv -LiteralPath (Join-Path $folder 'Inventory.csv') -NoTypeInformation -Encoding UTF8
  $rows | ForEach-Object { "[$($_.Status)] $($_.Tool)  $($_.Version)  $($_.BuiltUTC)"; $_.Purpose; $_.Folder; '' } |
    Set-Content -LiteralPath (Join-Path $folder 'Field-Guide.txt') -Encoding UTF8
  $count=@($rows | Where-Object Status -eq Intact).Count
  $stamp=Get-Date -Format 'yyyy-MM-dd HH:mm'
  $html=@"
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetKit | Field inventory</title>
<style>
body{background:#edf3f5;color:#152e43;margin:0;font:16px/1.55 Segoe UI,Arial,sans-serif}
header{background:#102c42;color:white;padding:30px 5%}h1{margin:4px 0;font-size:34px}
b{color:#62e1ce;letter-spacing:2px;font-size:13px}main{margin:20px 5%}
input{padding:12px;width:94%;max-width:500px;border:1px solid #93a9b6;border-radius:6px}
section{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:14px;margin:20px 0}
article{background:white;padding:18px;border-radius:8px;border-top:4px solid #bccbd1;overflow-wrap:anywhere}
article.ok{border-color:#008877}strong{float:right;color:#536876;font-size:13px}.ok strong{color:#007064}
h2{margin:0;font-size:19px}small{display:block;color:#425f72}a{color:#006969}
@media print{article{break-inside:avoid}input{display:none}section{display:block}}
</style><header><b>NETKIT &nbsp; / &nbsp; 4.0.1</b><h1>Field inventory</h1>
$count of $($rows.Count) catalog entries intact &nbsp; | &nbsp; $stamp local time</header>
<main><p><a href="../index.html#netkit">Field desk</a> &nbsp; / &nbsp; <a href="../index.html#triage">Guided triage</a> &nbsp; / &nbsp; <a href="../index.html#library">Learning library</a></p>Intact means recorded files match their local SHA256 baseline. Profiles intentionally omit tools.
A dash means no version or build date is available. Versions are inferred. Refresh with -Inventory.
<p><input aria-label="Filter tools" placeholder="Filter by symptom, tool, profile or status" oninput="for(const a of document.querySelectorAll('article'))a.hidden=!a.textContent.toLowerCase().includes(this.value.toLowerCase())"></p><section>
"@
  $cards=foreach ($row in $rows) {
    $class=if ($row.Status -eq 'Intact') { 'ok' } else { 'other' }
    $v=[Net.WebUtility]::HtmlEncode($row.Version)
    $st=[Net.WebUtility]::HtmlEncode($row.Status)
    $link='../'+$row.Folder.Replace('\','/')+'/'
    $loc=if ($class -eq 'ok') { "<a href='$link'>$($row.Folder)</a>" } else { $row.Folder }
    "<article class='$class'><strong>$st</strong><h2>$($row.Tool)</h2>$($row.Purpose)<p>$loc</p><small>Version $v &middot; Built $($row.BuiltUTC) UTC<br>$($row.Access)<br>$($row.Profiles)</small><a href='$($row.Source)'>Publisher page (online)</a></article>"
  }
  if (!(Test-Path -LiteralPath (Join-Path $Root 'index.html'))) {
    $html=$html -replace '<main><p>.*?</p>Intact','<main>Intact'
  }
  @($html)+$cards+@('</section>Manual extras include Cisco, Prolific and WCH console drivers. See README.txt for preparation and offline checks.</main></html>') |
    Set-Content -LiteralPath (Join-Path $folder 'Inventory.html') -Encoding UTF8
  Write-Host "Inventory: $folder ($count intact)"
}

function Get-RemoteState($target,$urls,$expected) {
  $meta=Get-Content -LiteralPath (Join-Path $target 'NetKit.json') -Raw -Encoding UTF8 | ConvertFrom-Json
  if (@($meta.Sources).Count -ne $urls.Count) { return 'Changed source' }
  $unknown=$false
  foreach ($url in $urls) {
    $plain=([uri]$url).GetLeftPart([UriPartial]::Path)
    $old=$meta.Sources | Where-Object Url -eq $plain | Select-Object -First 1
    if (!$old) { return 'Changed source' }
    if ($expected[$url]) {
      if ($expected[$url] -ne $old.SHA256) { return 'Changed digest' }
    } elseif ($plain -notmatch '\d+\.\d+') {
      $head=Invoke-WebRequest -UseBasicParsing -Method Head -Uri $url -TimeoutSec 25 -UserAgent $UA
      $last=$head.Headers['Last-Modified'] | Select-Object -First 1
      if (!$last) { $unknown=$true }
      elseif ([DateTimeOffset]::Parse($last) -gt [DateTimeOffset]([datetime]$meta.BuiltUtc)) { return 'Changed timestamp' }
    }
  }
  if ($unknown) { return 'Unknown' }
  'No change detected'
}

function Remove-OldCopies {
  $dir=Join-Path $Root 'Backups'
  if (!(Test-Path -LiteralPath $dir)) { Write-Host 'No backups.'; return }
  Assert-PlainPath $dir
  $old=@(foreach ($item in $catalog) {
    $pattern='^'+[regex]::Escape($item.Id)+'-\d{8}-\d{6}-[0-9a-f]{6}$'
    Get-ChildItem -LiteralPath $dir -Directory | Where-Object {
      if ($_.Name -match $pattern -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $manifest=Join-Path $_.FullName 'NetKit.json'
        if (Test-Path -LiteralPath $manifest) {
          try { (Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json).Id -eq $item.Id } catch { $false }
        }
      }
    } | Sort-Object Name -Descending | Select-Object -Skip 2
  })
  Write-Host "$($old.Count) older backups. Keeping two per package."
  foreach ($entry in $old) {
    Write-Host $entry.FullName
    if ($Apply) {
      Assert-Tree $entry.FullName
      Remove-Item -LiteralPath $entry.FullName -Recurse -Force
    }
  }
}
function Assert-PlainPath($Path) {
  if (Test-Path -LiteralPath $Path) {
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link or junction refused: $Path" }
  }
}
function Assert-Tree($Path) {
  Assert-PlainPath $Path
  if (!(Test-Path -LiteralPath $Path)) { return }
  foreach ($child in Get-ChildItem -LiteralPath $Path -Force) {
    if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link or junction refused: $child" }
    if ($child.PSIsContainer) { Assert-Tree $child.FullName }
  }
}
function Copy-Checked($from,$to) {
  $hash=(Get-FileHash -LiteralPath $from -Algorithm SHA256).Hash
  if ((Test-Path -LiteralPath $to) -and (Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash -eq $hash) { return }
  Write-Host "Copy $to"
  if ($Preview) { return }
  New-Folder ([IO.Path]::GetDirectoryName($to))
  $tmp="$to.$([guid]::NewGuid().ToString('N'))"
  try {
    [IO.File]::Copy($from,$tmp)
    if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $hash) { throw "Copy failed verification: $to" }
    $old="$tmp.old"
    if ([IO.File]::Exists($to)) { [IO.File]::Move($to,$old) }
    try { [IO.File]::Move($tmp,$to) } catch {
      if ([IO.File]::Exists($old)) { [IO.File]::Move($old,$to) }
      throw
    }
    [IO.File]::Delete($old)
  } finally { [IO.File]::Delete($tmp) }
}
function Sync-Kit($parent,$sourceRoot) {
  $dest=Get-Item -LiteralPath $parent
  if (!$dest.PSIsContainer -or $dest.PSProvider.Name -ne 'FileSystem') { throw 'Specify the existing USB data drive or parent directory.' }
  $Root=Join-Path $dest.FullName 'NetKit'
  $sep=[IO.Path]::DirectorySeparatorChar
  $a=$sourceRoot.TrimEnd($sep)+$sep
  $b=$Root.TrimEnd($sep)+$sep
  if ($a.StartsWith($b,[StringComparison]::OrdinalIgnoreCase) -or $b.StartsWith($a,[StringComparison]::OrdinalIgnoreCase)) { throw 'Source and destination overlap.' }
  Write-Host "Destination: $Root"
  Assert-PlainPath $dest.FullName
  Assert-Tree $Root
  if ((Test-Path -LiteralPath $Root) -and (Get-ChildItem -LiteralPath $Root -Force | Select-Object -First 1) -and !(Test-Path -LiteralPath (Join-Path $Root 'Get-NetKit.ps1'))) { throw 'Unrecognized NetKit folder. Choose a different destination.' }
  $items=@($catalog | Where-Object { Test-Path -LiteralPath (Join-Path $sourceRoot $_.Dest) })
  if (!$items.Count) { Write-Host "Manual and launchers only. No managed packages installed." }
  foreach ($item in $items) {
    $src=Join-Path $sourceRoot $item.Dest
    Assert-Tree $src
    $issue=Test-Package $src
    if ($issue) { throw "$($item.Id) in master: $issue. Repair before sync." }
  }
  foreach ($name in 'Get-NetKit.ps1','Get-NetKit.cmd','Field.cmd','README.txt') {
    Copy-Checked (Join-Path $kitHome $name) (Join-Path $Root $name)
  }
  foreach ($item in $items) {
    $copyFrom=Join-Path $sourceRoot $item.Dest
    $target=Join-Path $Root $item.Dest
    $manifest=Join-Path $target 'NetKit.json'
    if ((Test-Path -LiteralPath $target) -and !(Test-Path -LiteralPath $manifest)) { throw "Unmanaged folder at $target" }
    if ((Test-Path -LiteralPath $manifest) -and
        (Get-FileHash -LiteralPath $manifest).Hash -eq (Get-FileHash -LiteralPath (Join-Path $copyFrom 'NetKit.json')).Hash -and
        !(Test-Package $target)) { Write-Host "Intact $($item.Id)"; continue }
    Write-Host "Replace package $($item.Id)"
    if (!$Preview) { Update-Package $item $target $null @{} }
  }
  foreach ($extra in 'Extras','Apps') {
    $dir=Join-Path $sourceRoot $extra
    if (!(Test-Path -LiteralPath $dir)) { continue }
    Assert-Tree $dir
    foreach ($f in Get-ChildItem -LiteralPath $dir -Recurse -File -Force) {
      Copy-Checked $f.FullName (Join-Path $Root $f.FullName.Substring($a.Length))
    }
  }
  if (!$Preview) {
    Export-Guide $Root
    $Manual | Set-Content -LiteralPath (Join-Path $Root 'Docs\MANUAL-DOWNLOADS.txt') -Encoding UTF8
  }
}
function Watch-Volume {
  if ($env:OS -ne 'Windows_NT') { throw 'Watch requires Windows.' }
  $volume=Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DeviceID -eq $SyncTo.TrimEnd('\') }
  if (!$volume.VolumeSerialNumber -or $volume.DeviceID -eq $env:SystemDrive) { throw 'Specify a connected non-system drive letter.' }
  $serial=$volume.VolumeSerialNumber
  Write-Host "Watching $($volume.VolumeName) ($serial) while this window stays open. Ctrl+C stops."
  $seen=$false
  while ($true) {
    $found=@(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.VolumeSerialNumber -eq $serial })
    if ($found.Count -gt 1) { throw 'Ambiguous volume serial.' }
    if ($found.Count -eq 1 -and !$seen) {
      Sync-Kit ($found[0].DeviceID+'\') $Root
      Write-Host 'Sync finished. Waiting for removal and reinsertion.'
    }
    $seen=($found.Count -gt 0)
    Start-Sleep -Seconds 5
  }
}
function Export-NetDrivers {
  if ($env:OS -ne 'Windows_NT') { throw 'Driver export requires an elevated Windows PowerShell session.' }
  $drivers=@(Get-WindowsDriver -Online | Where-Object { $_.ClassName -eq 'Net' -and $_.Driver -match '^oem\d+\.inf$' })
  if (!$drivers.Count) { throw 'No third-party Net drivers were found.' }
  $folder=Join-Path $Root ("Extras\NIC-"+(Get-Date -Format 'yyyyMMdd-HHmmss'))
  if (Test-Path -LiteralPath $folder) { throw 'Export folder already exists.' }
  New-Folder $folder
  $drivers | Select-Object Driver,ProviderName,Version,Date | Export-Csv -LiteralPath (Join-Path $folder 'Index.csv') -NoTypeInformation -Encoding UTF8
  foreach ($driver in $drivers) {
    $out=Join-Path $folder $driver.Driver
    New-Folder $out
    & "$env:SystemRoot\System32\pnputil.exe" /export-driver $driver.Driver $out
    if ($LASTEXITCODE -ne 0) { throw "Partial export at $folder. Review before syncing." }
  }
  Write-Host "Review exported network drivers before syncing: $folder"
}
function Show-Manager {
  $pick='Essential'
  :manager while ($true) {
    Write-Host "NETKIT 4.0.1   |   $Root   |   $pick" -ForegroundColor Cyan
    Write-Host '1  Choose profile     2  Download missing / repair     3  Check sources'
    Write-Host '4  Update changed     5  Verify profile                6  Export inventory'
    Write-Host '7  Clean backups      8  Sync all installed to USB     9  List profile'
    Write-Host 'L  Open Network Field Manual and learning library'
    Write-Host 'M  Scan Tools and import a portable ZIP, executable or folder'
    Write-Host 'S  Import local Sysinternals Suite (ZIP or extracted folder)'
    Write-Host 'W  Watch USB          D  Export PC network drivers     Q  Exit'
    $action=Read-Host 'Selection'
    $params=@{Root=$Root;Profile=$pick}
    switch ($action) {
      'Q' { return }
      '1' {
        $choices='Essential','Enterprise','Recovery','Complete','Installed'
        $answer=Read-Host '1 Essential / 2 Enterprise / 3 Recovery (+ SystemRescue) / 4 Complete (both ISOs) / 5 Installed'
        if ($answer -match '^[1-5]$') { $pick=$choices[([int]$answer-1)] }
        continue manager
      }
      '2' {}
      '3' { $params.Check=$true }
      '4' { $params.Update=$true }
      '5' { $params.Verify=$true }
      '6' { $params.Inventory=$true }
      '7' {
        & $entryScript -Root $Root -Cleanup
        if ((Read-Host 'Type DELETE to remove listed backups') -ne 'DELETE') { continue manager }
        $params.Cleanup=$true
        $params.Apply=$true
      }
      {$_ -in '8','W'} {
        $drive=Read-Host 'USB data drive letter (example E)'
        if ($drive -notmatch '^[A-Za-z]$') { continue manager }
        $params.SyncTo=$drive+':\'
        try { & $entryScript -Root $Root -SyncTo $params.SyncTo -Preview } catch { Write-Warning (Format-KitError $_); continue manager }
        if ($LASTEXITCODE -ne 0) { continue manager }
        if ((Read-Host 'Includes Apps and Extras. Type SYNC to proceed') -ne 'SYNC') { continue manager }
        if ($action -eq 'W') { $params.Watch=$true }
      }
      '9' { $params.List=$true }
      'L' {
        $page=Join-Path $Root 'index.html'
        if (!(Test-Path -LiteralPath $page)) { $page=Get-ManualPath }
        if ($page) { Invoke-Item -LiteralPath $page }
        else { Write-Host 'Add Manual beside NetKit and run 6, or use Docs\Inventory.html.' }
        continue manager
      }
      'M' {
        $hits=@(Find-ManualCopies $Root | Sort-Object Id,Path)
        for ($i=0;$i -lt $hits.Count;$i++) { Write-Host "$($i+1)  $($hits[$i].Id)  $($hits[$i].Path)" }
        Write-Host 'ZIP imports all contents. EXE imports only that file. Use F for a whole app folder.'
        $answer=Read-Host 'Enter number, F for custom path, or Enter to cancel'
        if ($answer -eq 'F') {
          Write-Host ($portable.Keys -join ', ')
          $params.ImportTool=Read-Host 'Tool ID'
          $params.SourcePath=(Read-Host 'Path to ZIP, executable or dedicated folder').Trim('"')
          if ([string]::IsNullOrWhiteSpace($params.ImportTool) -or [string]::IsNullOrWhiteSpace($params.SourcePath)) { continue manager }
        } elseif ($answer -match '^[1-9]\d{0,5}$' -and [int]$answer -le $hits.Count) {
          $hit=$hits[([int]$answer-1)]
          $params.ImportTool=$hit.Id
          $params.SourcePath=$hit.Path
        } else { continue manager }
        Write-Host "Selected $($params.ImportTool) from $($params.SourcePath)"
        if ((Read-Host 'Review files for private settings before USB sync. Import now? [Y/N]') -ne 'Y') { continue manager }
      }
      'S' { $params.ImportSysinternals=$true }
      'D' { $params.ExportDrivers=$true }
      default { continue manager }
    }
    try { & $entryScript @params } catch { Write-Warning (Format-KitError $_) }
  }
}
$copyFrom=$null
if (@($List,$Verify,$Check,$Update,$Cleanup,$Inventory,$Menu,$ExportDrivers,$ImportSysinternals,[bool]$ImportTool,$Force,[bool]$SyncTo | Where-Object { $_ }).Count -gt 1) { throw 'Use one action at a time.' }
if ($Apply -and !$Cleanup) { throw 'Use -Apply only with -Cleanup.' }
if (($Preview -or $Watch) -and !$SyncTo) { throw 'Specify -SyncTo E:\ first.' }
if ($SourcePath -and !$ImportTool) { throw 'Use -SourcePath with -ImportTool.' }
if ($ImportTool) { Import-Portable; exit 0 }
if ($ImportSysinternals) { Import-Suite; exit 0 }
if ($ExportDrivers) { Export-NetDrivers; exit 0 }
if ($Menu) { Show-Manager; exit 0 }
if ($Cleanup) { Remove-OldCopies; exit 0 }
if ($Inventory) { Export-Guide $Root; exit 0 }
if ($SyncTo) {
  if ($SyncTo -match '^[a-z]:$') { $SyncTo+='\' }
  if ($Only) { throw 'Sync includes all installed tools. Omit -Only.' }
  if ($Watch) { Watch-Volume } else { Sync-Kit $SyncTo $Root }
  exit 0
}
foreach ($id in $Only) { if ($id -notin $catalog.Id) { throw "Unknown tool $id. See -List." } }
$selection=@(Get-Selection)
if ($List) {
  if (!$PSBoundParameters.ContainsKey('Profile') -and !$Only) { $selection=$catalog }
  $selection | Format-Table Id,Mode,Dest -AutoSize
  exit 0
}
if (!$selection.Count) { throw 'No matching packages. Choose a profile first.' }
Write-Host "NetKit folder: $Root"
if (!$Verify) {
  New-Folder $docs
  [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
$results=foreach ($item in $selection) {
  $target=Join-Path $Root $item.Dest
  Write-Host "[$($item.Id)]" -ForegroundColor Cyan
  $detail=''
  $urls=$null
  $expected=@{}
  try {
    if ((Test-Path -LiteralPath $target) -and !(Test-Path -LiteralPath (Join-Path $target 'NetKit.json')) -and (Get-ChildItem -LiteralPath $target -Force | Select-Object -First 1)) {
      if ($portable.ContainsKey($item.Id)) { throw 'Manual folder detected. Press M in the manager to register the local copy.' }
      throw 'Unmanaged folder. Use S for Sysinternals or move unrelated files to Extras.'
    }
    $problem=if (!$Force) { Test-Package $target }
    if ($problem -and !$Force -and (Test-Path -LiteralPath (Join-Path $target 'NetKit.json')) -and ((Get-Content -LiteralPath (Join-Path $target 'NetKit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).Sources.Origin -contains 'Manual')) {
      throw "Manual copy: $problem. Restore the original files or explicitly switch to the online package with -Force."
    }
    if ($Verify -and $problem) { throw $problem }
    $status='Intact'
    if ($problem) { $status='Needs repair'; $detail=$problem }
    elseif (($Check -or $Update) -and ((Get-Content -LiteralPath (Join-Path $target 'NetKit.json') -Raw -Encoding UTF8 | ConvertFrom-Json).Sources.Origin -contains 'Manual')) {
      $status='Manual - intact'
      $detail='Use -Only and -Force to switch to the online package.'
    }
    elseif ($Check -or $Update) {
      # Stay inside NetKit. %TEMP% can be an 8.3 short path that Remove-Item cannot delete.
      $stage=Join-Path $Root ".staging-$([guid]::NewGuid().ToString('N'))"
      New-Folder $stage
      try {
        $urls=@(& $item.Resolve)
        if (!$urls.Count) { throw 'No source found' }
        $status=Get-RemoteState $target $urls $expected
      } finally { [IO.Directory]::Delete($stage,$true) }
    }
    if (!$Check -and ($Force -or $problem -or ($Update -and $status -like 'Changed*'))) {
      Update-Package $item $target $urls $expected
      $status='Saved'
      $detail=''
    }
  } catch {
    $detail=Format-KitError $_
    $status='FAILED'
    Write-Warning "$($item.Id) - $detail"
    $Manual.Add("$($item.Id) -> $($item.Page) ($($item.Dest))")
  }
  [pscustomobject]@{Id=$item.Id;Status=$status;Folder=$item.Dest;Detail=$detail}
}
$results | Format-Table -Wrap
if (!$Verify) {
  $results | Export-Csv -LiteralPath (Join-Path $docs 'LastRun.csv') -NoTypeInformation -Encoding UTF8
  $Manual | Set-Content -LiteralPath (Join-Path $docs 'MANUAL-DOWNLOADS.txt') -Encoding UTF8
  Export-Guide $Root
}
if ($results.Status -contains 'FAILED') { exit 2 }
exit 0
