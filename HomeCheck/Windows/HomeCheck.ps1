#requires -Version 5.1

<#
.SYNOPSIS
Finds common gotchas on a home network. Read-only.

.DESCRIPTION
The Windows version of homecheck.py: the same checks and the same report file, with nothing to install.
It changes no settings, tries no passwords, only scans private addresses and needs no administrator rights.
Works in Windows PowerShell 5.1, which comes with Windows 10 and 11, and in PowerShell 7.

Double-click HomeCheck.cmd for a menu, or use the options below from a prompt.
Results print here and save to the reports folder next to this file. Open the saved file in the manual's
Home tab. It lists your devices and public address, so keep it private.

.PARAMETER List
Show every check and exit.
.PARAMETER Only
Run only these checks, such as dns,upnp. No report is saved.
.PARAMETER Skip
Leave these checks out.
.PARAMETER Lan
Also scan this private network, such as 192.168.30.0/24.
.PARAMETER Ssid
Also check this Wi-Fi name.
.PARAMETER Guest
Run from guest or IoT Wi-Fi. Tries everything the last normal report found on your main network.
.PARAMETER IsolatedFrom
With -Guest, try these hosts instead, such as 192.168.1.10,fileserver.local:445.
.PARAMETER Bufferbloat
Measure lag while the line is busy. Uses up to 130 MB of data.
.PARAMETER NoSave
Do not write a report file.
.PARAMETER Json
Print the report as JSON.

.EXAMPLE
.\HomeCheck.cmd -Only dns,upnp
Run two checks and print the results.
.EXAMPLE
.\HomeCheck.cmd -Guest
Run this after joining guest or IoT Wi-Fi, with a normal report already saved.
.EXAMPLE
.\HomeCheck.cmd -Lan 192.168.30.0/24 -Skip wifi
Scan a second network as well, and leave the Wi-Fi check out.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$List,
    [string[]]$Only = @(),
    [string[]]$Skip = @(),
    [string[]]$Lan = @(),
    [string[]]$Ssid = @(),
    [switch]$Guest,
    [string[]]$IsolatedFrom = @(),
    [switch]$Bufferbloat,
    [switch]$NoSave,
    [switch]$Json
)
Set-StrictMode -Off             # a strict profile should not change how this runs
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false     # netsh and arp use exit codes for ordinary answers

# ---------- Settings ----------
$Version = '1.0.0'
$Reports = Join-Path $PSScriptRoot 'reports'

# Outside addresses used by the internet checks
$PingTarget = '1.1.1.1'
$OnlineTests = 'example.com:443', '1.1.1.1:443', '9.9.9.9:443', 'www.google.com:443'
$PublicIpUrls = 'https://1.1.1.1/cdn-cgi/trace', 'https://api.ipify.org'
$Ipv6Tests = 'www.google.com', 'www.cloudflare.com', '2606:4700:4700::1111', '2620:fe::9'
$UnusedDns = '192.0.2.53'       # reserved for documentation. Nothing lives there, so any answer was intercepted.
$RebindNames = '10-11-12-13.sslip.io', '10-11-12-13.nip.io'     # public names that point at a private address
$NtpServers = 'time.cloudflare.com', 'pool.ntp.org'
$SpeedDown = 'https://speed.cloudflare.com/__down?bytes=25000000'
$SpeedUp = 'https://speed.cloudflare.com/__up'

# LAN scan limits
$MaxHosts = 1024
$BatchSize = 128                # connections tried at the same time
$ConnectTimeout = 600           # ms
$HearOnAnyAddress = $false      # the tests set this on Linux, where a socket bound to one address misses broadcasts

# Adapters that carry a VPN, by description
$VpnPattern = 'VPN|WireGuard|Wintun|TAP-|Tailscale|ZeroTier|AnyConnect|Cisco Secure|PANGP|Fortinet|Zscaler|Juniper|Check Point'

# Router ports worth knowing about. Status info means normal from the main network.
$RouterPorts = @{
    21   = @{ Name = 'FTP'; Status = 'check'; Why = 'File access with plain-text logins.' }
    22   = @{ Name = 'SSH'; Status = 'info'; Why = '' }
    23   = @{ Name = 'Telnet'; Status = 'problem'; Why = 'Logins travel in plain text.' }
    80   = @{ Name = 'web page (HTTP)'; Status = 'info'; Why = '' }
    443  = @{ Name = 'web page (HTTPS)'; Status = 'info'; Why = '' }
    445  = @{ Name = 'file sharing'; Status = 'check'; Why = 'Routers rarely need this. Look for a USB storage feature.' }
    7547 = @{ Name = 'ISP remote management (TR-069)'; Status = 'check'; Why = 'Lets the provider change settings. Common on ISP-supplied routers.' }
    8080 = @{ Name = 'web page (8080)'; Status = 'info'; Why = '' }
    8443 = @{ Name = 'web page (8443)'; Status = 'info'; Why = '' }
}

# Ports tried on every device, and on guest checks with nothing better to go on
$DevicePorts = @{
    21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 53 = 'DNS'; 80 = 'HTTP'; 443 = 'HTTPS'; 445 = 'SMB'; 873 = 'rsync'
    1883 = 'MQTT'; 2049 = 'NFS'; 2375 = 'Docker API'; 3306 = 'MySQL'; 3389 = 'Remote Desktop'; 5432 = 'PostgreSQL'
    5555 = 'Android debugging'; 5900 = 'VNC'; 6379 = 'Redis'; 8080 = 'HTTP 8080'; 8443 = 'HTTPS 8443'
    9100 = 'printer'; 9200 = 'Elasticsearch'; 27017 = 'MongoDB'; 32400 = 'Plex'
}
$GuestPorts = 22, 80, 139, 443, 445, 2375, 3389, 5000, 8080, 8443, 9100, 32400
$RiskyMappings = '22', '23', '80', '443', '445', '2375', '3389', '5900', '8080', '8443'

# What an open port means. With a Probe, a harmless hello has to confirm it first. Without one, the open port is the finding.
$ServiceFindings = @(
    @{ Port = 2375; Probe = 'Test-DockerOpen'; Status = 'problem'; Title = 'Docker can be controlled by anyone on the LAN'
        Why = 'That is full control of the host with no login.'; Fix = 'Remove the TCP listener on 2375 or put it behind TLS.' }
    @{ Port = 6379; Probe = 'Test-RedisOpen'; Status = 'problem'; Title = 'Redis has no password'
        Why = 'Anyone on the LAN can read and change its data.'; Fix = 'Stop publishing the port, or set requirepass.' }
    @{ Port = 5900; Probe = 'Test-VncOpen'; Status = 'problem'; Title = 'VNC has no password'
        Why = 'Anyone on the LAN can use that screen.'; Fix = 'Set a password or turn it off.' }
    @{ Port = 445; Probe = 'Test-OldSmb'; Status = 'problem'; Title = 'File sharing still accepts SMBv1'
        Why = 'It is obsolete and was the WannaCry route.'; Fix = 'On Unraid: Settings > SMB > Enable NetBIOS: No.' }
    @{ Port = 23; Probe = ''; Status = 'problem'; Title = 'Telnet is on'
        Why = 'Logins travel in plain text. Printers and cameras often ship this way.'; Fix = 'Turn it off, or move the device to the IoT network if you cannot.' }
    @{ Port = 1883; Probe = 'Test-MqttOpen'; Status = 'check'; Title = 'MQTT accepts connections with no login'
        Why = 'Anyone on this network can read and send sensor messages.'; Fix = 'Add a username and password on the broker.' }
    @{ Port = 5555; Probe = ''; Status = 'check'; Title = 'Android debugging is on'
        Why = 'Common on a Shield or Fire TV after sideloading.'; Fix = 'Turn off network debugging when you are done with it.' }
    @{ Port = 21; Probe = ''; Status = 'check'; Title = 'FTP is on'
        Why = 'Logins travel in plain text. Printers often ship this way.'; Fix = 'Turn it off, or use SMB or SFTP.' }
    @{ Port = 873; Probe = ''; Status = 'check'; Title = 'rsync is listening'
        Why = 'Its shares can be open without a login.'; Fix = 'Make sure each module needs one.' }
    @{ Port = 3306; Probe = ''; Status = 'check'; Title = 'MySQL is reachable from the LAN'
        Why = 'Containers rarely need a published database port.'; Fix = 'Keep it on the internal Docker network.' }
    @{ Port = 5432; Probe = ''; Status = 'check'; Title = 'PostgreSQL is reachable from the LAN'
        Why = 'Containers rarely need a published database port.'; Fix = 'Keep it on the internal Docker network.' }
    @{ Port = 9200; Probe = ''; Status = 'check'; Title = 'Elasticsearch is reachable from the LAN'
        Why = 'Older versions have no login.'; Fix = 'Stop publishing the port.' }
    @{ Port = 27017; Probe = ''; Status = 'check'; Title = 'MongoDB is reachable from the LAN'
        Why = 'Older versions have no login.'; Fix = 'Stop publishing the port.' }
)

# Every check, in the order they run. Optional ones only run when their switch is given.
$Checks = [ordered]@{
    link        = @{ Run = 'Test-Link'; Internet = $false; Optional = $false; About = 'Cable speed, duplex, interface errors, VPN in the way' }
    latency     = @{ Run = 'Test-Latency'; Internet = $false; Optional = $false; About = 'Lost or slow pings to the router and the internet' }
    mtu         = @{ Run = 'Test-Mtu'; Internet = $true; Optional = $false; About = 'Large packets getting stuck' }
    clock       = @{ Run = 'Test-Clock'; Internet = $true; Optional = $false; About = "This computer's clock" }
    nat         = @{ Run = 'Test-Nat'; Internet = $true; Optional = $false; About = 'Double NAT and carrier NAT' }
    dns         = @{ Run = 'Test-Dns'; Internet = $true; Optional = $false; About = 'Who answers DNS, whether devices can dodge it, tampering' }
    ipv6        = @{ Run = 'Test-Ipv6'; Internet = $false; Optional = $false; About = 'Half-working IPv6' }
    bufferbloat = @{ Run = 'Test-Bufferbloat'; Internet = $true; Optional = $true; About = 'Lag while the line is busy' }
    dhcp        = @{ Run = 'Test-Dhcp'; Internet = $false; Optional = $false; About = 'A second DHCP server' }
    upnp        = @{ Run = 'Test-Upnp'; Internet = $false; Optional = $false; About = 'Ports opened to the internet by devices' }
    gateway     = @{ Run = 'Test-Gateway'; Internet = $false; Optional = $false; About = 'Services on the router itself' }
    lan         = @{ Run = 'Test-Lan'; Internet = $false; Optional = $false; About = 'Devices and risky services' }
    wifi        = @{ Run = 'Test-Wifi'; Internet = $false; Optional = $false; About = 'Wi-Fi security, signal and channel' }
}


# ---------- Small helpers ----------
function Add-Finding([string]$Status, [string]$Title, [string]$Detail = '', [string]$Fix = '') {
    $Run.Findings.Add([pscustomobject]@{ check = $Run.Check; status = $Status; title = $Title; detail = $Detail; fix = $Fix })
}

function Format-Count([int]$Count, [string]$Word) {
    if ($Count -eq 1) { "1 $Word" } else { "$Count ${Word}s" }
}

function Format-Text([string]$Text) {
    # Names come from other devices. Keep them short and free of control characters.
    $clean = $Text -replace '\p{C}', ''
    $clean.Substring(0, [math]::Min(60, $clean.Length))
}

function Format-Ms([double]$Value) {
    if ($Value -lt 1) { 'under 1 ms' } else { "$([math]::Round($Value)) ms" }
}

function Get-Median([double[]]$Values) {
    $sorted = @($Values | Sort-Object)
    $middle = [math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { $sorted[$middle] } else { ($sorted[$middle - 1] + $sorted[$middle]) / 2 }
}

function Split-List([string[]]$Items) {
    # powershell.exe -File passes a,b as one string
    $Items -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
}

function ConvertTo-Number([string]$Address) {
    $b = [Net.IPAddress]::Parse($Address).GetAddressBytes()
    [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + $b[3]
}

function ConvertFrom-Number([long]$Number) {
    (24, 16, 8, 0 | ForEach-Object { ($Number -shr $_) -band 255 }) -join '.'
}

function Get-Subnet([string]$Text) {
    # The network around an address such as 192.168.1.20/24, or $null if it is not one
    if ($Text -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') { return }
    $address, $prefix, $parsed = $Matches[1], [int]$Matches[2], $null
    if ($prefix -gt 32 -or -not [Net.IPAddress]::TryParse($address, [ref]$parsed)) { return }
    $size = [long][math]::Pow(2, 32 - $prefix)
    $number = ConvertTo-Number $address
    $first = $number - $number % $size
    [pscustomobject]@{ Text = "$(ConvertFrom-Number $first)/$prefix"; First = $first; Size = $size; Prefix = $prefix }
}

function Test-Overlap($A, $B) {
    $A.First -lt $B.First + $B.Size -and $B.First -lt $A.First + $A.Size
}

function Test-CarrierAddress([string]$Address) {
    # 100.64.0.0/10, which ISPs use when customers share a public address
    $Address -match '^100\.(\d+)\.\d+\.\d+$' -and [int]$Matches[1] -ge 64 -and [int]$Matches[1] -le 127
}

function Test-PrivateAddress([string]$Address) {
    # Private, carrier-shared, loopback, link-local and unique-local addresses
    $ip = $null
    if (-not [Net.IPAddress]::TryParse(($Address -split '%')[0], [ref]$ip)) { return $false }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 16) { return $ip.IsIPv6LinkLocal -or ($b[0] -band 0xFE) -eq 0xFC -or $ip.Equals([Net.IPAddress]::IPv6Loopback) }
    $b[0] -in 0, 10, 127 -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or (Test-CarrierAddress $Address)
}


# ---------- Network facts ----------
function Get-Connection {
    <# The connection this computer is using right now, or $null without a router. #>
    # Ask Windows which address it would use for the internet. Nothing is sent.
    $source = ''
    $socket = New-Object Net.Sockets.Socket 'InterNetwork', 'Dgram', 'Udp'
    try { $socket.Connect($PingTarget, 53); $source = $socket.LocalEndPoint.Address.ToString() } catch { } finally { $socket.Close() }

    # Every adapter that is up or in use, with its router if it has one
    $ways = @(foreach ($a in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($a.NetworkInterfaceType -eq 'Loopback') { continue }
            try { $p = $a.GetIPProperties() } catch { continue }
            $gateway = $p.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and "$($_.Address)" -ne '0.0.0.0' } | Select-Object -First 1
            $local = @($p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' })
            $active = $source -in @($local | ForEach-Object { "$($_.Address)" })
            if (-not $active -and $a.OperationalStatus -ne 'Up') { continue }
            $vpn = $a.NetworkInterfaceType -in 'Ppp', 'Tunnel' -or "$($a.Name) $($a.Description)" -match $VpnPattern
            [pscustomobject]@{ Adapter = $a; Properties = $p; Gateway = "$($gateway.Address)"; Local = $local; Vpn = $vpn; Active = $active }
        })
    $active = $ways | Where-Object { $_.Active } | Select-Object -First 1
    $routed = @($ways | Where-Object { $_.Gateway })
    $use = $active
    if (-not $active -or $active.Vpn -or -not $active.Gateway) {
        # On a VPN, look at the real adapter underneath so the local checks still mean something
        $use = $routed | Where-Object { -not $_.Vpn } | Select-Object -First 1
        if (-not $use) { $use = $routed | Select-Object -First 1 }
    }
    if (-not $use) { return }

    $address = @($use.Local | Where-Object { "$($_.Address)" -eq $source })[0]
    if (-not $address) { $address = $use.Local[0] }
    $ip, $prefix = "$($address.Address)", [int]$address.PrefixLength
    $v6 = @($use.Properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' -and -not $_.Address.IsIPv6LinkLocal } | ForEach-Object { "$($_.Address)" })
    $v6Routers = @($use.Properties.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { "$($_.Address)" } | Sort-Object -Unique)
    # Windows lists fec0:0:0:ffff::1 to ::3 when no IPv6 DNS server is set. They are placeholders.
    $dns = @($use.Properties.DnsAddresses | ForEach-Object { "$_" } | Where-Object { $_ -notlike 'fec0:0:0:ffff::*' } | Select-Object -Unique)
    $speed = try { $use.Adapter.Speed } catch { 0 }
    $dhcp = try { @($use.Properties.DhcpServerAddresses | ForEach-Object { "$_" } | Where-Object { $_ -notin '0.0.0.0', '255.255.255.255' })[0] } catch { '' }

    @{
        # These names go into the report, so they match homecheck.py
        Net = [ordered]@{
            iface = $use.Adapter.Name; ip = $ip; prefix = $prefix; gateway = $use.Gateway
            mac = ($use.Adapter.GetPhysicalAddress().ToString() -replace '(..)(?=.)', '$1:').ToLower()
            dns = [string[]]$dns; wireless = $use.Adapter.NetworkInterfaceType -eq 'Wireless80211'; vpn = "$(if ($active -and $active.Vpn) { $active.Adapter.Name })"
            speed = $(if ($speed -gt 0) { [int][math]::Round($speed / 1e6) }); duplex = ''
            defaults = [string[]]@($routed | ForEach-Object { "$($_.Adapter.Name) via $($_.Gateway)" }); v6 = [string[]]$v6; v6_routers = [string[]]$v6Routers
            lan = (Get-Subnet "$ip/$prefix").Text; public = ''; wan = ''
        }
        Subnet = Get-Subnet "$ip/$prefix"
        Adapter = $use.Adapter
        LeaseFrom = "$dhcp"
    }
}

function New-Run($Connection) {
    <# Everything one run collects. #>
    @{
        Net = $Connection.Net; Subnet = $Connection.Subnet; Adapter = $Connection.Adapter; LeaseFrom = $Connection.LeaseFrom
        Findings = New-Object Collections.Generic.List[object]; Devices = New-Object Collections.Generic.List[object]; Mappings = @()
        Check = ''; Online = $null; Upnp = $null; UpnpUnread = @()
    }
}


# ---------- Probes ----------
function Find-OpenPort([string[]]$Target, [int]$Timeout = $ConnectTimeout) {
    <# Try many "address:port" pairs side by side and return the ones that answer. #>
    for ($i = 0; $i -lt $Target.Count; $i += $BatchSize) {
        $wave = @(foreach ($t in $Target[$i..([math]::Min($i + $BatchSize, $Target.Count) - 1)]) {
                $name, $port = $t -split ':'
                $socket = New-Object Net.Sockets.Socket 'InterNetwork', 'Stream', 'Tcp'
                try { @{ Target = $t; Socket = $socket; Call = $socket.BeginConnect($name, [int]$port, $null, $null) } } catch { $socket.Close() }
            })
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            Start-Sleep -Milliseconds 10
            $busy = $false
            foreach ($w in $wave) { if (-not $w.Call.IsCompleted) { $busy = $true; break } }
        } while ($busy -and $clock.ElapsedMilliseconds -lt $Timeout)
        foreach ($w in $wave) {
            if ($w.Call.IsCompleted -and $w.Socket.Connected) { $w.Target }
            $w.Socket.Close()
        }
    }
}

function Test-Online {
    if ($null -eq $Run.Online) { $Run.Online = @(Find-OpenPort $OnlineTests 4000).Count -gt 0 }
    $Run.Online
}

function Open-Tcp([string]$Address, [int]$Port, [int]$Timeout = 1500) {
    <# A connected TcpClient, or nothing. The caller closes it. #>
    $client = New-Object Net.Sockets.TcpClient
    try {
        if ($client.ConnectAsync($Address, $Port).Wait($Timeout)) {
            $client.ReceiveTimeout = $client.SendTimeout = $Timeout
            return $client
        }
    } catch { }
    $client.Close()
}

function Send-Hello([string]$Address, [int]$Port, [byte[]]$Hello) {
    <# Open a connection, send a hello and return the first bytes that come back. #>
    $answer = [byte[]]@()
    $client = Open-Tcp $Address $Port
    if ($client) {
        try {
            $stream = $client.GetStream()
            $stream.Write($Hello, 0, $Hello.Length)
            $buffer = New-Object byte[] 1024
            $count = $stream.Read($buffer, 0, $buffer.Length)
            if ($count) { $answer = [byte[]]$buffer[0..($count - 1)] }
        } catch { } finally { $client.Close() }
    }
    , $answer
}

function Send-Ping([string[]]$Address, [int]$Count = 1, [int]$Timeout = 1000) {
    <# Ping several addresses side by side. Returns a table of address to reply times in ms. #>
    $times = @{}
    foreach ($a in $Address) { $times[$a] = New-Object Collections.Generic.List[double] }
    for ($i = 0; $i -lt $Count; $i++) {
        if ($i) { Start-Sleep -Milliseconds 200 }
        $calls = @(foreach ($a in $Address) { try { @{ To = $a; Task = (New-Object Net.NetworkInformation.Ping).SendPingAsync($a, $Timeout) } } catch { } })
        foreach ($c in $calls) {
            try { $reply = $c.Task.GetAwaiter().GetResult(); if ($reply.Status -eq 'Success') { $times[$c.To].Add($reply.RoundtripTime) } } catch { }
        }
    }
    $times
}

function Send-Probe([string]$Address, [object[]]$Probe) {
    <# One ping per @{ Ttl; Size }, all at once and never fragmented. Returns a reply or $null for each, in order. #>
    $calls = @(foreach ($p in $Probe) {
            $options = New-Object Net.NetworkInformation.PingOptions $p.Ttl, $true
            try { (New-Object Net.NetworkInformation.Ping).SendPingAsync($Address, 1000, (New-Object byte[] $p.Size), $options) } catch { $null }
        })
    , @(foreach ($c in $calls) { try { $c.GetAwaiter().GetResult() } catch { $null } })
}

function Get-FirstHop([string]$Target, [int]$Count = 4) {
    <# Addresses of the first few routers on the way out. '' marks one that did not answer. #>
    $hops = @('') * $Count
    foreach ($try in 1, 2) {
        $replies = Send-Probe $Target @(1..$Count | ForEach-Object { @{ Ttl = $_; Size = 32 } })
        for ($i = 0; $i -lt $Count; $i++) {
            if (-not $hops[$i] -and $replies[$i] -and $replies[$i].Status -in 'TtlExpired', 'TimeExceeded', 'Success') { $hops[$i] = "$($replies[$i].Address)" }
        }
        if ($hops -notcontains '') { break }
    }
    $end = [array]::IndexOf($hops, $Target)
    if ($end -ge 0) { $hops = $hops[0..$end] }
    , [string[]]$hops
}

function Read-Web([string]$Url, [string]$Body = '', [string]$SoapAction = '', [int]$Timeout = 6000, [switch]$Direct) {
    <# Small HTTP helper. Returns the page, or '' on any failure. -Direct is for devices on the LAN: no proxy, no redirects. #>
    try {
        $request = [Net.WebRequest]::Create($Url)
        $request.UserAgent = "HomeCheck/$Version"
        $request.Timeout = $request.ReadWriteTimeout = $Timeout
        if ($Direct) { $request.Proxy = $null; $request.AllowAutoRedirect = $false }
        if ($Body) {
            $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
            $request.Method = 'POST'
            $request.ContentType = 'text/xml; charset="utf-8"'
            $request.Headers.Add('SOAPAction', $SoapAction)
            $request.ContentLength = $bytes.Length
            $out = $request.GetRequestStream(); $out.Write($bytes, 0, $bytes.Length); $out.Close()
        }
        $reply = $request.GetResponse()
        try {
            $reader = New-Object IO.StreamReader $reply.GetResponseStream()
            $buffer = New-Object char[] 200000      # a broken device should not be able to fill memory
            $count = $reader.ReadBlock($buffer, 0, $buffer.Length)
            [string]::new($buffer, 0, $count)
        } finally { $reply.Close() }
    } catch { '' }
}

function Get-PublicAddress {
    foreach ($url in $PublicIpUrls) {
        if ((Read-Web $url) -match '(?m)(?:^|ip=)(\d+\.\d+\.\d+\.\d+)\s*$') { return $Matches[1] }
    }
    ''
}


# ---------- DNS ----------
function Read-DnsName([byte[]]$Data, [int]$At) {
    <# The name at one position in a DNS reply, and the position after it. #>
    $parts, $end, $jumps = @(), 0, 0
    while ($At -lt $Data.Length -and $Data[$At]) {
        if ($Data[$At] -ge 0xC0) {                  # compression pointer
            if (-not $end) { $end = $At + 2 }
            if (++$jumps -gt 20) { break }
            $At = ($Data[$At] -band 0x3F) * 256 + $Data[$At + 1]
        } else {
            $parts += [Text.Encoding]::ASCII.GetString($Data, $At + 1, [math]::Min($Data[$At], $Data.Length - $At - 1))
            $At += 1 + $Data[$At]
        }
    }
    @{ Name = $parts -join '.'; Next = $(if ($end) { $end } else { $At + 1 }) }
}

function ConvertFrom-DnsReply([byte[]]$Data) {
    <# Every A, AAAA and PTR answer in a DNS reply. #>
    $at = 12
    for ($i = $Data[4] * 256 + $Data[5]; $i -gt 0; $i--) { $at = (Read-DnsName $Data $at).Next + 4 }
    for ($i = $Data[6] * 256 + $Data[7]; $i -gt 0; $i--) {
        $at = (Read-DnsName $Data $at).Next
        if ($at + 10 -gt $Data.Length) { return }
        $kind, $length = ($Data[$at] * 256 + $Data[$at + 1]), ($Data[$at + 8] * 256 + $Data[$at + 9])
        $at += 10
        if ($at + $length -gt $Data.Length) { return }
        if (($kind -eq 1 -and $length -eq 4) -or ($kind -eq 28 -and $length -eq 16)) { "$([Net.IPAddress]::new([byte[]]$Data[$at..($at + $length - 1)]))" }
        elseif ($kind -eq 12) { (Read-DnsName $Data $at).Name }
        $at += $length
    }
}

function New-Question([string]$Name, [string]$Server, [int]$Type = 1) {
    @{ Name = $Name; Server = $Server; Type = $Type }
}

function Invoke-DnsQuery([object[]]$Question, [int]$Timeout = 2000, [int]$Tries = 1) {
    <#
      Ask many DNS questions over UDP at once. Type 1 is an address and 12 is a name.
      Returns one entry per question, in order: $null with no reply, or @{ Answers; Ms }.
    #>
    $replies = New-Object object[] $Question.Count
    for ($try = 0; $try -lt $Tries; $try++) {
        $open = @(for ($i = 0; $i -lt $Question.Count; $i++) {
                if ($replies[$i]) { continue }
                $id = [byte[]]((Get-Random -Maximum 256), (Get-Random -Maximum 256))
                $packet = $id + [byte[]](1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
                foreach ($part in $Question[$i].Name -split '\.') { $text = [Text.Encoding]::ASCII.GetBytes($part); $packet += [byte]$text.Length; $packet += $text }
                $packet = [byte[]]($packet + [byte[]](0, 0, $Question[$i].Type, 0, 1))
                try {
                    $server = [Net.IPAddress]::Parse($Question[$i].Server)
                    $udp = [Net.Sockets.UdpClient]::new($server.AddressFamily)
                    $udp.Connect($server, 53)       # only this server can answer, so a forged reply from elsewhere is ignored
                    [void]$udp.Send($packet, $packet.Length)
                    @{ Index = $i; Id = $id; Udp = $udp; Clock = [Diagnostics.Stopwatch]::StartNew() }
                } catch { }
            })
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($open.Count -and $clock.ElapsedMilliseconds -lt $Timeout) {
            try { [void]$open[0].Udp.Client.Poll(5000, 'SelectRead') } catch { }    # wait up to 5 ms
            $open = @(foreach ($o in $open) {
                    try {
                        if (-not $o.Udp.Client.Poll(0, 'SelectRead')) { $o; continue }
                        $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                        $data = $o.Udp.Receive([ref]$from)
                        if ($data.Length -lt 12 -or $data[0] -ne $o.Id[0] -or $data[1] -ne $o.Id[1]) { $o; continue }
                        $replies[$o.Index] = @{ Answers = @(ConvertFrom-DnsReply $data); Ms = $o.Clock.Elapsed.TotalMilliseconds }
                    } catch { }                     # port closed, so no reply is coming
                    $o.Udp.Close()
                })
        }
        foreach ($o in $open) { $o.Udp.Close() }
    }
    , $replies
}


# ---------- UPnP and NAT-PMP ----------
function Read-Xml([string]$Text) {
    <# Parse XML from a device. Document type tricks are refused. #>
    if (-not $Text) { return }
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = 'Prohibit'
    $settings.XmlResolver = $null
    try {
        $xml = New-Object Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.Load([Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings))
        , $xml
    } catch { }
}

function Get-XmlText($Node, [string]$Tag) {
    # First matching tag at any depth, whatever its namespace
    if ($Node) { $hit = $Node.SelectSingleNode(".//*[local-name()='$Tag']"); if ($hit) { return $hit.InnerText.Trim() } }
    ''
}

function Find-UpnpRouter([double]$Seconds = 2.5) {
    <# Description addresses of every router that answers UPnP discovery, by sender. #>
    $found = @{}
    $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse($Run.Net.ip), 0))
    try {
        $udp.Client.SetSocketOption('IP', 'MulticastTimeToLive', 2)
        $udp.Client.SetSocketOption('IP', 'MulticastInterface', [Net.IPAddress]::Parse($Run.Net.ip).GetAddressBytes())
        foreach ($kind in 1, 2) {
            $ask = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 1`r`nST: urn:schemas-upnp-org:device:InternetGatewayDevice:$kind`r`n`r`n"
            $bytes = [Text.Encoding]::ASCII.GetBytes($ask)
            # Asking the router directly as well gets past a strict PC firewall
            foreach ($to in '239.255.255.250', $Run.Net.gateway) { try { [void]$udp.Send($bytes, $bytes.Length, $to, 1900) } catch { } }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
            try {
                if (-not $udp.Client.Poll(100000, 'SelectRead')) { continue }
                $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                $text = [Text.Encoding]::ASCII.GetString($udp.Receive([ref]$from))
            } catch { continue }                    # Windows reports a refused packet here
            if ($text -match '(?im)^location:\s*(http://([\d.]+)\S*)' -and (Test-PrivateAddress $Matches[2]) -and -not $found.ContainsKey("$($from.Address)")) { $found["$($from.Address)"] = $Matches[1] }
        }
    } finally { $udp.Close() }
    $found
}

function Read-UpnpRouter([string]$Location) {
    <# Outside address and open port mappings from one UPnP router. #>
    $page = Read-Xml (Read-Web $Location -Direct)
    if (-not $page) { return }
    $service = $page.SelectNodes("//*[local-name()='service']") | Where-Object { (Get-XmlText $_ 'serviceType') -match ':WAN(IP|PPP)Connection:\d$' } | Select-Object -First 1
    if (-not $service) { return }
    $kind = Get-XmlText $service 'serviceType'
    $base = Get-XmlText $page 'URLBase'
    if (-not $base) { $base = $Location }
    $control = [uri]::new([uri]$base, (Get-XmlText $service 'controlURL'))
    if ($control.Host -ne ([uri]$Location).Host) { return }     # a device must not point these questions somewhere else

    $call = {
        param($Action, $Arguments)
        $body = '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' +
            "<s:Body><u:$Action xmlns:u=`"$kind`">$Arguments</u:$Action></s:Body></s:Envelope>"
        , (Read-Xml (Read-Web "$control" -Body $body -SoapAction "`"$kind#$Action`"" -Direct))
    }
    $mappings = @(for ($i = 0; $i -lt 100; $i++) {              # the router reports an error past the last entry
            $entry = & $call 'GetGenericPortMappingEntry' "<NewPortMappingIndex>$i</NewPortMappingIndex>"
            $client = Get-XmlText $entry 'NewInternalClient'
            if (-not $client) { break }
            [pscustomobject]@{
                outside = Format-Text (Get-XmlText $entry 'NewExternalPort'); protocol = Format-Text (Get-XmlText $entry 'NewProtocol')
                to = Format-Text "${client}:$(Get-XmlText $entry 'NewInternalPort')"; name = Format-Text (Get-XmlText $entry 'NewPortMappingDescription')
            }
        })
    @{ Wan = Select-WanAddress (Get-XmlText (& $call 'GetExternalIPAddress' '') 'NewExternalIPAddress'); Mappings = $mappings }
}

function Select-WanAddress([string]$Address) {
    # Routers answer 0.0.0.0 or nothing when they do not know
    if ($Address -match '^\d+(\.\d+){3}$' -and $Address -ne '0.0.0.0') { $Address } else { '' }
}

function Get-UpnpRouter {
    <# Discovery runs once and is shared by the NAT and UPnP checks. #>
    if ($null -eq $Run.Upnp) {
        $Run.Upnp = @{}
        $places = Find-UpnpRouter
        foreach ($ip in @($places.Keys | Sort-Object)) {
            $data = Read-UpnpRouter $places[$ip]
            if ($data) { $Run.Upnp[$ip] = $data } else { $Run.UpnpUnread += $ip }
        }
    }
    $Run.Upnp
}

function Read-NatPmp([string]$Router) {
    <# Outside address according to the router's NAT-PMP service, or ''. #>
    $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $udp.Client.ReceiveTimeout = 1000
        $udp.Connect($Router, 5351)
        [void]$udp.Send([byte[]](0, 0), 2)
        $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $d = $udp.Receive([ref]$from)
        if ($d.Length -ge 12 -and $d[1] -eq 128 -and $d[2] -eq 0 -and $d[3] -eq 0) { return Select-WanAddress ($d[8..11] -join '.') }
    } catch { } finally { $udp.Close() }
    ''
}


# ---------- DHCP ----------
function Get-DhcpOffer([double]$Seconds = 5) {
    <#
      Broadcast a DHCP DISCOVER and collect every OFFER. No lease is requested.
      It asks as a client on port 68, and as a relay on port 67 so replies come straight to this address. Windows can hold
      port 68 for itself, and then only the second way hears anything. Returns $null if neither port could be opened.
    #>
    $net, $offers, $sockets = $Run.Net, @{}, @()
    $id = [byte[]](1..4 | ForEach-Object { Get-Random -Maximum 256 })
    $bind = if ($HearOnAnyAddress) { [Net.IPAddress]::Any } else { [Net.IPAddress]::Parse($net.ip) }
    $mac = [byte[]]($net.mac -split ':' | ForEach-Object { [Convert]::ToByte($_, 16) })

    foreach ($port in 68, 67) {
        $packet = New-Object byte[] 300
        $packet[0], $packet[1], $packet[2] = 1, 1, 6                        # request, Ethernet, 6-byte hardware address
        [Array]::Copy($id, 0, $packet, 4, 4)
        if ($port -eq 68) { $packet[10] = 0x80 }                            # ask for broadcast replies
        else { $packet[3] = 1; [Array]::Copy([Net.IPAddress]::Parse($net.ip).GetAddressBytes(), 0, $packet, 24, 4) }    # one hop, relay address
        [Array]::Copy($mac, 0, $packet, 28, 6)
        # Magic cookie, message type 1 (discover), wanted options, end
        $options = [byte[]](99, 130, 83, 99, 53, 1, 1, 55, 5, 1, 3, 6, 51, 54, 255)
        [Array]::Copy($options, 0, $packet, 236, $options.Length)
        $socket = New-Object Net.Sockets.Socket 'InterNetwork', 'Dgram', 'Udp'
        try {
            $socket.EnableBroadcast = $true
            $socket.SetSocketOption('Socket', 'ReuseAddress', $true)
            $socket.Bind([Net.IPEndPoint]::new($bind, $port))
            $sockets += @{ Socket = $socket; Packet = $packet }
        } catch { $socket.Close() }
    }
    if (-not $sockets.Count) { return }

    # Windows Firewall lets answers in for 4 seconds after a broadcast, so ask again before that runs out
    $clock, $asks = [Diagnostics.Stopwatch]::StartNew(), 0
    $everyone = [Net.IPEndPoint]::new([Net.IPAddress]::Broadcast, 67)
    try {
        while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
            if ($clock.Elapsed.TotalSeconds -ge 2 * $asks) {
                $asks++
                foreach ($s in $sockets) { try { [void]$s.Socket.SendTo($s.Packet, $everyone) } catch { } }
            }
            foreach ($s in $sockets) {
                try {
                    if (-not $s.Socket.Poll(20000, 'SelectRead')) { continue }
                    $data, $from = (New-Object byte[] 1500), [Net.EndPoint][Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
                    $length = $s.Socket.ReceiveFrom($data, [ref]$from)
                } catch { continue }
                $offer = ConvertFrom-DhcpOffer ([byte[]]$data[0..($length - 1)]) $id "$($from.Address)"
                if ($offer) { $offers[$offer.Server] = $offer }
            }
        }
    } finally { foreach ($s in $sockets) { $s.Socket.Close() } }
    , @($offers.Values | Sort-Object { ConvertTo-Number $_.Server })
}

function ConvertFrom-DhcpOffer([byte[]]$Data, [byte[]]$Id, [string]$Source) {
    <# Read an OFFER that answers our question. Anything else returns nothing. #>
    if ($Data.Length -lt 244 -or $Data[0] -ne 2 -or (Compare-Object $Data[4..7] $Id -SyncWindow 0)) { return }
    $options, $at = @{}, 240
    while ($at + 1 -lt $Data.Length -and $Data[$at] -ne 255) {
        if ($Data[$at] -eq 0) { $at++; continue }
        $length = $Data[$at + 1]
        if ($length) { $options[[int]$Data[$at]] = [byte[]]$Data[($at + 2)..($at + 1 + $length)] }
        $at += 2 + $length
    }
    if (-not $options[53] -or $options[53][0] -ne 2) { return }
    $many = { param($Raw) for ($i = 0; $i + 3 -lt $Raw.Count; $i += 4) { $Raw[$i..($i + 3)] -join '.' } }
    $server = @(& $many $options[54])[0]
    [pscustomobject]@{
        Server = $(if ($server) { $server } else { $Source }); Address = $Data[16..19] -join '.'
        Gateway = "$(@(& $many $options[3])[0])"; Dns = @(& $many $options[6])
    }
}


# ---------- Service probes: a polite hello that shows whether a login is required ----------
function Test-OldSmb([string]$Address) {
    # An SMBv1 greeting that offers one dialect. Servers with SMBv1 off hang up or refuse it.
    $ascii = [Text.Encoding]::ASCII
    $dialect = [byte[]]2 + $ascii.GetBytes('NT LM 0.12') + [byte]0
    $header = [byte[]]255 + $ascii.GetBytes('SMBr') + [byte[]](0, 0, 0, 0, 24, 1, 40) + (New-Object byte[] 12) + [byte[]](255, 255, 254, 202, 0, 0, 0, 0)
    $message = $header + [byte[]](0, $dialect.Length, 0) + $dialect
    $d = Send-Hello $Address 445 ([byte[]]([byte[]](0, 0, 0, $message.Length) + $message))
    $d.Length -gt 38 -and $ascii.GetString($d, 5, 3) -eq 'SMB' -and ($d[9..12] -join '') -eq '0000' -and $d[36] -ne 0 -and -not ($d[37] -eq 255 -and $d[38] -eq 255)
}

function Test-DockerOpen([string]$Address) {
    (Read-Web "http://${Address}:2375/version" -Timeout 2000 -Direct) -match 'ApiVersion'
}

function Test-RedisOpen([string]$Address) {
    [Text.Encoding]::ASCII.GetString((Send-Hello $Address 6379 ([Text.Encoding]::ASCII.GetBytes("PING`r`n")))).StartsWith('+PONG')
}

function Test-MqttOpen([string]$Address) {
    # Connect with the client name homecheck and no login. The fourth byte back is 0 when that was accepted.
    $ascii = [Text.Encoding]::ASCII
    $hello = [byte[]]([byte[]](16, 21, 0, 4) + $ascii.GetBytes('MQTT') + [byte[]](4, 2, 0, 5, 0, 9) + $ascii.GetBytes('homecheck'))
    $d = Send-Hello $Address 1883 $hello
    $d.Length -ge 4 -and $d[0] -eq 32 -and $d[3] -eq 0
}

function Test-VncOpen([string]$Address) {
    # True when the server offers security type 1, which means no password
    $client = Open-Tcp $Address 5900
    if (-not $client) { return $false }
    try {
        $stream, $buffer, $got = $client.GetStream(), (New-Object byte[] 64), 0
        while ($got -lt 12) { $n = $stream.Read($buffer, $got, 12 - $got); if (-not $n) { return $false }; $got += $n }
        $banner = [Text.Encoding]::ASCII.GetString($buffer, 0, 12)
        if (-not $banner.StartsWith('RFB 003.00')) { return $false }
        $stream.Write($buffer, 0, 12)
        $n = $stream.Read($buffer, 0, 64)
        if ($banner[10] -eq '3') { return $n -ge 4 -and ($buffer[0..3] -join '') -eq '0001' }      # version 3.3 picks for us
        $n -gt 1 -and $buffer[0] -gt 0 -and $buffer[1..$buffer[0]] -contains 1
    } catch { $false } finally { $client.Close() }
}


# ---------- Checks: this connection ----------
function Test-Link {
    $net = $Run.Net
    if ($net.vpn) {
        Add-Finding check 'This computer is on a VPN' "Internet traffic leaves through $($net.vpn), so those results describe the VPN and not your home network." 'Turn the VPN off and run this again.'
    }
    if ($net.defaults.Count -gt 1 -and -not $net.vpn) {
        Add-Finding info 'This computer has more than one way out' ($net.defaults -join ', ') 'Fine if you meant it. Unplug one if you see odd results.'
    }
    if ($net.wireless) {
        Add-Finding info 'Testing over Wi-Fi' 'A wired computer gives cleaner numbers. Slowness here may only be the Wi-Fi.'
    } else {
        $net.duplex = Get-Duplex
        if ($net.duplex -eq 'half') { Add-Finding problem 'The wired link is half duplex' "$($net.iface) at $($net.speed) Mb/s." 'Set both ends to auto. Then swap the cable.' }
        elseif ($net.speed -and $net.speed -lt 1000) {
            Add-Finding check "The wired link is only $($net.speed) Mb/s" 'Gigabit needs all four pairs in the cable. One bad pair drops the link to 100.' 'Swap the cable first, then try another switch port.'
        } elseif ($net.speed) { Add-Finding ok "Wired link is $($net.speed) Mb/s" }
        try {
            $stats = $Run.Adapter.GetIPStatistics()
            $bad, $packets = $stats.IncomingPacketsWithErrors, ($stats.UnicastPacketsReceived + $stats.NonUnicastPacketsReceived)
            if ($bad -and $bad * 100000 -gt $packets) { Add-Finding check 'This computer is receiving damaged frames' "$bad errors in $packets packets." 'Swap the cable, then the switch port.' }
        } catch { }
    }
    if ($Run.Subnet.Prefix -ge 24 -and $net.lan -match '^(192\.168\.[01]|10\.0\.0)\.0/') {
        Add-Finding info "Your network uses a very common range ($($net.lan))" 'Hotels, offices and other homes use it too. A VPN back home breaks when both ends match.' 'Only worth changing if you use a VPN to get home.'
    }
}

function Get-Duplex {
    # 1 is half and 2 is full. Virtual adapters leave it empty.
    try {
        $index = $Run.Adapter.GetIPProperties().GetIPv4Properties().Index
        switch ((Get-NetAdapter -InterfaceIndex $index).MediaDuplexState) { 1 { 'half' } 2 { 'full' } default { '' } }
    } catch { '' }
}

function Test-Latency {
    $count = 30
    $targets = @(@{ Label = 'your router'; Address = $Run.Net.gateway })
    if (Test-Online) { $targets += @{ Label = 'the internet'; Address = $PingTarget } }
    $replies = Send-Ping @($targets | ForEach-Object { $_.Address }) $count
    $blame = if ($Run.Net.wireless) { 'Wi-Fi signal or interference' } else { 'a cable, a switch port or a busy router' }
    foreach ($target in $targets) {
        $label, $router, $times = $target.Label, ($target.Label -eq 'your router'), $replies[$target.Address]
        $lost = $count - $times.Count
        if (-not $times.Count) { Add-Finding info "No ping reply from $label" "$($target.Address) may simply ignore pings."; continue }
        $middle = Get-Median $times
        $detail = "$lost of $count lost, typical $(Format-Ms $middle), worst $(Format-Ms ($times | Measure-Object -Maximum).Maximum) ($($target.Address))."
        if ($lost -gt 1 -and $router -and $targets.Count -gt 1 -and $count - $replies[$PingTarget].Count -le 1) {
            # Routers answer pings last, so judge by what gets past it
            Add-Finding info 'The router skips some pings' "$detail Traffic through it is clean, so this is not a fault."
        } elseif ($lost -ge $count * 0.2) {
            Add-Finding problem "Heavy packet loss to $label" $detail $(if ($router) { "Look at $blame." } else { 'If the router line is clean, call the ISP.' })
        } elseif ($lost -gt 1) {
            Add-Finding check "Some packet loss to $label" $detail $(if ($router) { "Run it again. If it repeats, look at $blame." } else { 'Run it again at another time of day.' })
        } elseif ($router -and $middle -gt $(if ($Run.Net.wireless) { 30 } else { 5 })) {
            Add-Finding check 'The router is slow to answer' $detail "Look at $blame."
        } else { Add-Finding ok "Clean path to $label" $detail }
    }
}

function Test-Mtu {
    # Two small and two full-size packets first
    $first = Send-Probe $PingTarget @(56, 56, 1472, 1472 | ForEach-Object { @{ Ttl = 64; Size = $_ } })
    $worked = @(foreach ($r in $first) { $r -and $r.Status -eq 'Success' })
    if (-not ($worked[0] -or $worked[1])) { return Add-Finding skipped 'Packet size test needs ping, and something is blocking it' }
    if ($worked[2] -or $worked[3]) { return Add-Finding ok 'Full-size packets get through' }
    $told = @($first[2], $first[3] | Where-Object { $_ -and $_.Status -eq 'PacketTooBig' }).Count -gt 0

    # Find the largest that survives, 16 sizes at a time, each sent twice
    $low, $high = 56, 1472
    while ($high - $low -gt 1) {
        $step = [int][math]::Max(1, [math]::Ceiling(($high - $low) / 17))
        $sizes = @(for ($s = $low + $step; $s -lt $high; $s += $step) { $s })
        $replies = Send-Probe $PingTarget @($sizes + $sizes | ForEach-Object { @{ Ttl = 64; Size = $_ } })
        for ($i = 0; $i -lt $sizes.Count; $i++) {
            $pair = $replies[$i], $replies[$i + $sizes.Count]
            if (@($pair | Where-Object { $_ -and $_.Status -eq 'PacketTooBig' }).Count) { $told = $true }
            if (@($pair | Where-Object { $_ -and $_.Status -eq 'Success' }).Count) { $low = $sizes[$i] }
        }
        $high = @($sizes + $high | Where-Object { $_ -gt $low })[0]
    }
    $size = $low + 28
    if ($size -ge 1488 -and $told) { Add-Finding ok "Largest packet is $size bytes" 'Normal for PPPoE.' }
    elseif ($told) { Add-Finding info "Largest packet is $size bytes" 'The network says so properly, so apps adjust. A VPN or tunnel is the usual reason.' }
    else {
        Add-Finding problem "Packets over $size bytes vanish" 'Nothing reports the limit, so some sites and VPNs connect and then hang.' "Set the router's WAN MTU to $size, or turn on MSS clamping."
    }
}

function Test-Clock {
    $epoch = [datetime]::new(1970, 1, 1)
    foreach ($server in $NtpServers) {
        $udp = [Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
        try {
            $udp.Client.ReceiveTimeout = 2000
            $udp.Connect($server, 123)
            $ask = New-Object byte[] 48
            $ask[0] = 0x23
            $sent = ([datetime]::UtcNow - $epoch).TotalSeconds
            [void]$udp.Send($ask, 48)
            $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
            $d = $udp.Receive([ref]$from)
            $back = ([datetime]::UtcNow - $epoch).TotalSeconds
        } catch { continue } finally { $udp.Close() }
        if ($d.Length -lt 48) { continue }
        # Time servers count seconds from 1900
        $time = [double]$d[40] * 16777216 + $d[41] * 65536 + $d[42] * 256 + $d[43] + ($d[44] * 256 + $d[45]) / 65536 - 2208988800
        $off = [math]::Abs($time - ($sent + $back) / 2)
        $text = if ($off -lt 90) { 'Off by {0:0.0} seconds.' -f $off } else { 'Off by {0:0} minutes.' -f ($off / 60) }
        if ($off -gt 60) { return Add-Finding problem 'The clock is wrong' $text 'Turn on automatic time. Certificates and login codes fail when it drifts.' }
        if ($off -gt 2) { return Add-Finding check 'The clock is drifting' $text 'Turn on automatic time.' }
        return Add-Finding ok 'The clock is right'
    }
    Add-Finding info 'No time server answered' 'The router may block outside NTP. Fine if it serves time itself.'
}


# ---------- Checks: the way out ----------
function Test-Nat {
    $net = $Run.Net
    $net.public = Get-PublicAddress
    $net.wan = Read-NatPmp $net.gateway
    if (-not $net.wan) { $net.wan = "$(@((Get-UpnpRouter).Values | ForEach-Object { $_.Wan } | Where-Object { $_ })[0])" }
    $hops = Get-FirstHop $PingTarget
    $path = 'Path out: ' + (@($hops | ForEach-Object { if ($_) { $_ } else { 'no reply' } }) -join ' > ') + '.'
    $beyond = @($hops | Select-Object -Skip 1 | Where-Object { $_ -and $_ -ne $net.gateway })
    $carrier = @($beyond | Where-Object { Test-CarrierAddress $_ })
    $inside = @($beyond | Where-Object { (Test-PrivateAddress $_) -and -not (Test-CarrierAddress $_) })
    $effect = 'Port forwards, game hosting, a VPN server at home and direct Plex remote access will not work until this is fixed.'
    $public = if ($net.public) { $net.public } else { 'your public address' }
    if ($carrier -or (Test-CarrierAddress $net.wan)) {
        Add-Finding check 'Your ISP is sharing one public address (carrier NAT)' "$path $effect" 'Ask the ISP for a public address, or use Tailscale or a similar service to get home.'
    } elseif ($net.wan -and $net.public -and $net.wan -ne $net.public) {
        Add-Finding $(if (Test-PrivateAddress $net.wan) { 'problem' } else { 'check' }) 'Two devices are doing NAT' "The router's outside address is $($net.wan), but the internet sees $($net.public). $effect" `
            'Put the ISP modem in bridge mode, or the inner router in access point mode.'
    } elseif ($net.wan -and $net.wan -eq $net.public) {
        Add-Finding ok 'No double NAT' "The router holds the public address $($net.public)."
    } elseif ($inside) {
        Add-Finding check 'There may be a second router in the path' "$path $($inside[0]) is a private address beyond your router. Some ISPs use these internally, so confirm it." `
            "Compare the router's WAN address with $public. If they differ, put the ISP modem in bridge mode."
    } else {
        Add-Finding ok 'No sign of double NAT' "$path To be certain, the router's WAN address should be $public."
    }
}

function Test-Dns {
    $net = $Run.Net
    if (-not $net.dns) { return Add-Finding problem 'This computer has no DNS server' '' 'Check the DHCP settings on the router.' }
    # A server counts as local when it is private or shares this computer's IPv6 network
    $near = @($net.v6 | ForEach-Object { [Net.IPAddress]::Parse($_).GetAddressBytes()[0..7] -join '.' })
    $isLocal = { param($s) (Test-PrivateAddress $s) -or ($s -match ':' -and ([Net.IPAddress]::Parse($s).GetAddressBytes()[0..7] -join '.') -in $near) }
    $inside = @($net.dns | Where-Object { & $isLocal $_ })
    $outside = @($net.dns | Where-Object { $_ -notin $inside })
    $ask = @($net.dns | ForEach-Object { New-Question 'example.com' $_ })
    $replies = Invoke-DnsQuery $ask -Tries 2
    $timed = Invoke-DnsQuery $ask               # the first round includes PowerShell warming up, so time a second one
    $dead = @(for ($i = 0; $i -lt $net.dns.Count; $i++) { if (-not $replies[$i]) { $net.dns[$i] } })
    if ($dead) { Add-Finding problem "A DNS server is not answering: $($dead -join ', ')" 'Every lookup that tries it first waits several seconds.' 'Remove it from the DHCP settings.' }
    if ($inside -and $outside) {
        Add-Finding check "This computer mixes your router's DNS with a public one" "Local: $($inside -join ', '). Public: $($outside -join ', ')." `
            'Lookups that use the public one skip your filtering and local names. Hand out only the router.'
    }
    $server = @(@($inside) + @($outside) | Where-Object { $_ -notin $dead })[0]
    if (-not $server) { return }

    # Ask everything else at once: a made-up name, a server that does not exist, two public servers, and names that point inside
    $fakeName = 'hc-' + [guid]::NewGuid().ToString('N').Substring(0, 16) + '.com'
    $questions = @((New-Question $fakeName $server), (New-Question 'example.com' $UnusedDns), (New-Question 'example.com' '1.1.1.1'), (New-Question 'example.com' '8.8.8.8')) +
        @($RebindNames | ForEach-Object { New-Question $_ $server })
    $answers = Invoke-DnsQuery $questions -Tries 2
    $fake, $caught, $one, $eight, $rebind = $answers
    if ($fake -and $fake.Answers) {
        Add-Finding check 'Failed lookups are being rewritten' "A made-up name came back as $($fake.Answers[0])." "Usually the ISP's DNS. Set the router to use 1.1.1.1, 9.9.9.9 or 8.8.8.8."
    }
    if ($caught) {
        Add-Finding ok 'DNS is intercepted by your router' 'Devices with hardcoded DNS still go through it. On Firewalla this is DNS Booster.' `
            'Apps using DNS over HTTPS can still get around it. Firewalla has a DoH target list you can block.'
    } elseif ($one -or $eight) {
        Add-Finding check 'Devices can go around your DNS' 'A question sent straight to a public server got through, so anything with hardcoded DNS skips your filtering.' `
            'Firewalla: turn DNS Booster on for this device (it is on by default). Other routers: redirect or block outbound port 53.'
    } else { Add-Finding ok 'Outside DNS servers are blocked' 'Devices have to use yours.' }
    # DNS rebinding: does the router hand back private addresses for public names?
    $rebind = @($rebind | Where-Object { $_ })
    if (@($rebind | ForEach-Object { $_.Answers } | Where-Object { Test-PrivateAddress $_ }).Count) {
        Add-Finding info 'DNS rebinding protection is off' 'A web page can point its own name at a device on your network. Common, and it keeps Plex simple.' `
            'Put a password on every admin page, including the NAS, cameras and printer.'
    } elseif ($rebind) {
        Add-Finding info 'DNS rebinding protection looks on' 'Good for security, but it can force Plex apps onto a slow relay.' 'If Plex says indirect at home, allow plex.direct on the router.'
    }
    if (-not $dead -and -not ($inside -and $outside)) {
        Add-Finding ok 'DNS is answering' (@(for ($i = 0; $i -lt $net.dns.Count; $i++) {
                    "$($net.dns[$i]) in $(Format-Ms $(if ($timed[$i]) { $timed[$i].Ms } else { $replies[$i].Ms }))"
                }) -join ', ')
    }
}

function Test-Ipv6 {
    $net = $Run.Net
    $public = @($net.v6 | Where-Object { -not (Test-PrivateAddress $_) })
    if (-not $public) { return Add-Finding ok 'No public IPv6 on this computer' 'Nothing extra to protect.' }
    if ($net.v6_routers.Count -gt 1) {
        Add-Finding check 'More than one IPv6 router is advertising' ($net.v6_routers -join ', ') 'One should be your router. Find the other, often an old router or a hotspot.'
    }
    $calls = @(foreach ($name in $Ipv6Tests) { $client = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6); try { @{ Client = $client; Task = $client.ConnectAsync($name, 443) } } catch { $client.Close() } })
    $clock, $works = [Diagnostics.Stopwatch]::StartNew(), $false
    while (-not $works -and $clock.ElapsedMilliseconds -lt 3500 -and @($calls | Where-Object { -not $_.Task.IsCompleted }).Count) {
        Start-Sleep -Milliseconds 20
        $works = @($calls | Where-Object { $_.Task.Status -eq 'RanToCompletion' }).Count -gt 0
    }
    $works = $works -or @($calls | Where-Object { $_.Task.Status -eq 'RanToCompletion' }).Count -gt 0
    foreach ($c in $calls) { $c.Client.Close() }
    if ($works) {
        Add-Finding info 'IPv6 is live' "This computer has its own public address ($($public[0])). NAT does not hide it, so the router's firewall is the only shield." `
            'Confirm inbound IPv6 is blocked. Port forward lists do not cover it.'
    } elseif (Test-Online) {
        Add-Finding problem 'IPv6 is half working' "This computer has a public address ($($public[0])) but cannot reach anything with it. Apps pause before falling back." `
            "Fix IPv6 on the router's WAN, or turn it off on the LAN."
    }
}

# Runs in the background, one per stream, and counts bytes as they move. It writes its own HTTP because the built-in
# clients hold a whole upload in memory first, which would count it as sent before it left.
$StreamWorker = {
    param([uri]$Url, [bool]$Upload, [hashtable]$Shared, [int]$Number, [string]$Agent)
    $client = New-Object Net.Sockets.TcpClient
    try {
        $client.SendTimeout = $client.ReceiveTimeout = 20000
        $client.Connect($Url.Host, $Url.Port)
        $stream = $client.GetStream()
        if ($Url.Scheme -eq 'https') {
            $stream = New-Object Net.Security.SslStream $stream
            $stream.AuthenticateAsClient($Url.Host, $null, [Security.Authentication.SslProtocols]::Tls12, $false)
        }
        $block, $blocks = (New-Object byte[] 65536), 122                    # 122 blocks is 8 MB
        $head = "$(if ($Upload) { 'POST' } else { 'GET' }) $($Url.PathAndQuery) HTTP/1.1`r`nHost: $($Url.Authority)`r`nUser-Agent: $Agent`r`nConnection: close`r`n"
        if ($Upload) { $head += "Content-Type: application/octet-stream`r`nContent-Length: $($blocks * $block.Length)`r`n" }
        $bytes = [Text.Encoding]::ASCII.GetBytes("$head`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        if ($Upload) {
            for ($i = 0; $i -lt $blocks -and -not $Shared.Done; $i++) { $stream.Write($block, 0, $block.Length); $Shared["moved$Number"] += $block.Length }
            if (-not $Shared.Done) { [void]$stream.Read($block, 0, $block.Length) }
        } else {
            while (-not $Shared.Done) { $count = $stream.Read($block, 0, $block.Length); if (-not $count) { break }; $Shared["moved$Number"] += $count }
        }
    } catch { } finally { $client.Close() }
}

function Measure-Handshake([double]$Seconds, $Streams = $null) {
    <# Time new connections for a while, or until every stream has finished. Returns the times in ms. #>
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        if ($Streams -and -not @($Streams | Where-Object { -not $_.Call.IsCompleted }).Count) { break }
        $start = $clock.Elapsed.TotalMilliseconds
        $client = Open-Tcp $PingTarget 443 3000
        if ($client) { $clock.Elapsed.TotalMilliseconds - $start; $client.Close() }
        Start-Sleep -Milliseconds 100
    }
}

function Test-Bufferbloat {
    $idle = @(Measure-Handshake 2)
    if (-not $idle) { return Add-Finding skipped 'Could not measure idle lag' }
    $base = Get-Median $idle
    foreach ($word in 'download', 'upload') {
        $shared = [hashtable]::Synchronized(@{ Done = $false; moved0 = 0; moved1 = 0; moved2 = 0; moved3 = 0 })
        $url = if ($word -eq 'upload') { $SpeedUp } else { $SpeedDown }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $streams = @(foreach ($number in 0..3) {
                $shell = [powershell]::Create()
                [void]$shell.AddScript($StreamWorker).AddArgument($url).AddArgument($word -eq 'upload').AddArgument($shared).AddArgument($number).AddArgument("HomeCheck/$Version")
                @{ Shell = $shell; Call = $shell.BeginInvoke() }
            })
        $busy = @(Measure-Handshake 8 $streams)
        $seconds = $clock.Elapsed.TotalSeconds
        $shared.Done = $true
        $moved = $shared.moved0 + $shared.moved1 + $shared.moved2 + $shared.moved3
        foreach ($s in $streams) { if (-not $s.Call.AsyncWaitHandle.WaitOne(2000)) { $s.Shell.Stop() }; $s.Shell.Dispose() }
        if ($moved -lt 1000000) { Add-Finding skipped "The $word test could not move enough data"; continue }
        if ($busy.Count -lt 3) { Add-Finding ok "The line finished the $word test too fast to show any lag"; continue }
        $extra = [math]::Max(0, (Get-Median $busy) - $base)
        $detail = '{0:0} ms idle, {1:0} ms during a {2:0} Mb/s {3}.' -f $base, ($base + $extra), ($moved * 8 / $seconds / 1e6), $word
        if ($extra -gt 100) { Add-Finding problem "Heavy lag during ${word}s" $detail 'Turn on Smart Queue on the Firewalla (or SQM) and set it a little under your real speed.' }
        elseif ($extra -gt 30) { Add-Finding check "Some lag during ${word}s" $detail 'Smart Queue or SQM on the router helps games and calls.' }
        else { Add-Finding ok "Little lag during ${word}s" $detail }
    }
}


# ---------- Checks: your network ----------
function Test-Dhcp {
    $net, $lease = $Run.Net, $Run.LeaseFrom
    $offers = Get-DhcpOffer
    if ($null -eq $offers) {
        Add-Finding skipped 'A second DHCP server: not checked' $(if ($lease) { "Something is using the DHCP ports. Windows got its address from $lease." } else { 'Something is using the DHCP ports.' }) 'Run it again in a minute.'
    } elseif (-not $offers.Count -and $lease) {
        Add-Finding info 'No DHCP server answered the test' "Windows got its address from $lease, so one is there. A firewall may be hiding the replies." 'On Linux, homecheck.py with sudo sees every reply.'
    } elseif (-not $offers.Count) {
        Add-Finding check 'No DHCP server answered' 'Fine if every device has a fixed address. Otherwise new devices cannot join.' 'Check that DHCP is on at the router.'
    } else {
        $null = Send-Ping @($offers | ForEach-Object { $_.Server }) 1 500      # fills in the ARP table, which has the hardware addresses
        $macs = Read-ArpTable
        $lines = @(foreach ($o in $offers) {
                $mac = if ($macs[$o.Server]) { " ($($macs[$o.Server]))" } else { '' }
                "$($o.Server)$mac hands out gateway $(if ($o.Gateway) { $o.Gateway } else { 'none' }) and DNS $(if ($o.Dns) { $o.Dns -join ', ' } else { 'none' })"
            })
        if ($offers.Count -gt 1) {
            return Add-Finding problem "$($offers.Count) DHCP servers are answering" "$($lines -join '. ')." `
                'Only the router should. The other is often an old router or an access point in router mode. Turn off DHCP there.'
        }
        $offer = $offers[0]
        if ($offer.Gateway -and $offer.Gateway -ne $net.gateway) {
            Add-Finding check 'DHCP hands out a different gateway than this computer uses' "$($lines[0]). This computer uses $($net.gateway)." 'Look for a fixed address here or a wrong DHCP setting.'
        }
        $private = @($offer.Dns | Where-Object { Test-PrivateAddress $_ })
        if ($private -and $private.Count -lt $offer.Dns.Count) {
            Add-Finding check 'DHCP hands out your router and a public DNS server' ($offer.Dns -join ', ') 'Devices pick either one, so filtering works only some of the time. Hand out only the router.'
        }
        if ($lease -and $lease -ne $offer.Server) {
            Add-Finding check 'This address came from a different DHCP server' "Windows got it from $lease, but $($offer.Server) answered the test." 'Look for a second DHCP server, often an old router. A server you replaced recently also looks like this.'
        }
        Add-Finding ok 'One DHCP server' "$($lines[0])."
    }
}

function Test-Upnp {
    $routers = Get-UpnpRouter
    if ($Run.UpnpUnread) {
        Add-Finding check 'UPnP is on, but its open ports could not be read' "$($Run.UpnpUnread -join ', ') announced itself and then gave no usable details." "Look for UPnP and open ports in the router's settings."
        if (-not $routers.Count) { return }
    }
    if (-not $routers.Count) { return Add-Finding ok 'UPnP is off or not answering' 'Devices cannot open ports by themselves.' }
    if ($routers.Count -gt 1) {
        Add-Finding check 'More than one router is announcing itself' (@($routers.Keys | Sort-Object) -join ', ') 'The extra one is often an access point left in router mode.'
    }
    $Run.Mappings = @($routers.Values | ForEach-Object { $_.Mappings })
    if (-not $Run.Mappings) {
        return Add-Finding info 'UPnP is on, with nothing open right now' 'Any device can open a port to the internet without asking.' 'Turn it off unless a game console needs it.'
    }
    $bad = @($Run.Mappings | Where-Object { ($_.to -split ':')[-1] -in $RiskyMappings }).Count
    $text = @($Run.Mappings | Select-Object -First 12 | ForEach-Object { "$($_.protocol) $($_.outside) to $($_.to)$(if ($_.name) { " ($($_.name))" })" }) -join '; '
    Add-Finding $(if ($bad) { 'problem' } else { 'check' }) "UPnP has $(Format-Count $Run.Mappings.Count 'port') open to the internet" "$text." `
        'Close anything you do not recognize, then turn UPnP off or limit it to one device.'
}

function Test-Gateway {
    $found = @(Find-OpenPort @($RouterPorts.Keys | Sort-Object | ForEach-Object { "$($Run.Net.gateway):$_" }) 1000 | ForEach-Object { [int]($_ -split ':')[1] })
    foreach ($port in $found) {
        $item = $RouterPorts[$port]
        if ($item.Status -ne 'info') { Add-Finding $item.Status "The router has $($item.Name) open" $item.Why "Turn it off in the router's admin settings." }
    }
    if ($found -contains 80 -and $found -notcontains 443 -and $found -notcontains 8443) {
        Add-Finding check "The router's admin page has no HTTPS" 'The password crosses your network in plain text.' 'Turn on HTTPS, or manage it only over a cable.'
    }
    $plain = @($found | Where-Object { $RouterPorts[$_].Status -eq 'info' } | ForEach-Object { $RouterPorts[$_].Name })
    if ($plain) {
        Add-Finding info 'Router services open to this network' ($plain -join ', ') 'Normal from your main network. Guest and IoT networks should not reach them. Test that with -Guest.'
    } else { Add-Finding ok 'No admin services open on the router' }
}

function Read-ArpTable {
    <# Address to hardware address, for the adapter in use. #>
    $table = @{}
    try {
        foreach ($line in (arp.exe -a -N $Run.Net.ip)) {
            if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s') { $table[$Matches[1]] = $Matches[2].Replace('-', ':').ToLower() }
        }
    } catch { }
    $table
}

function Find-Device($Network) {
    <# Everything on one network, as address to hardware address. #>
    $found = @{}
    $count = [math]::Min($Network.Size, $MaxHosts)
    $skip = if ($Network.Size -gt 2) { 1 } else { 0 }           # leave out the network and broadcast addresses
    $addresses = @(for ($i = $skip; $i -lt $count - $skip; $i++) { ConvertFrom-Number ($Network.First + $i) })
    if (-not (Test-Overlap $Network $Run.Subnet)) {
        # Another subnet has no ARP from here, so look for common ports
        foreach ($hit in Find-OpenPort @(foreach ($a in $addresses) { foreach ($p in 443, 80, 22, 445) { "${a}:$p" } })) { $found[($hit -split ':')[0]] = '' }
        return $found
    }
    # An empty packet makes Windows look each address up. The ARP table then holds the answers. It only keeps so many
    # neighbors, so work in halves of a normal network and read it after each.
    $socket = New-Object Net.Sockets.Socket 'InterNetwork', 'Dgram', 'Udp'
    try {
        for ($i = 0; $i -lt $addresses.Count; $i += 128) {
            $part = $addresses[$i..([math]::Min($i + 128, $addresses.Count) - 1)]
            foreach ($round in 1, 2) {
                foreach ($a in $part) {
                    if (-not $found.ContainsKey($a)) { try { [void]$socket.SendTo([byte[]]@(), [Net.IPEndPoint]::new([Net.IPAddress]::Parse($a), 9)) } catch { } }
                }
                Start-Sleep -Milliseconds 1200
                $table = Read-ArpTable
                foreach ($a in $part) { if ($table[$a] -and $table[$a] -notin '00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff') { $found[$a] = $table[$a] } }
            }
        }
    } finally { $socket.Close() }
    $found
}

function Test-Lan {
    $net, $found = $Run.Net, @{}
    foreach ($text in @($net.lan) + @(Split-List $Lan)) {
        $network = Get-Subnet $text
        if (-not (Test-PrivateAddress ($network.Text -split '/')[0]) -or $network.Size -gt $MaxHosts) {
            Add-Finding skipped "Did not scan $($network.Text)" 'Only private networks up to /22 are scanned.'
            continue
        }
        $more = Find-Device $network
        foreach ($ip in $more.Keys) { $found[$ip] = $more[$ip] }
    }
    $found.Remove($net.ip)
    if (-not $found.Count) { return Add-Finding info 'No other devices found' 'Normal on guest Wi-Fi with client isolation.' }

    $addresses = @($found.Keys | Sort-Object { ConvertTo-Number $_ })
    $ports = @($DevicePorts.Keys | Sort-Object)
    $open = @(Find-OpenPort @(foreach ($a in $addresses) { foreach ($p in $ports) { "${a}:$p" } }))
    # Ask the router what each address is called
    $resolver = @($net.dns | Where-Object { $_ -notmatch ':' -and (Test-PrivateAddress $_) })[0]
    if (-not $resolver) { $resolver = $net.gateway }
    $replies = Invoke-DnsQuery @(foreach ($a in $addresses) { $b = $a -split '\.'; New-Question "$($b[3]).$($b[2]).$($b[1]).$($b[0]).in-addr.arpa" $resolver 12 }) -Timeout 1000
    $names = @{}
    for ($i = 0; $i -lt $addresses.Count; $i++) { if ($replies[$i] -and $replies[$i].Answers) { $names[$addresses[$i]] = Format-Text ($replies[$i].Answers[0] -split '\.')[0] } }

    foreach ($a in $addresses) {
        $mac = $found[$a]
        $Run.Devices.Add([pscustomobject]@{
                ip = $a; mac = $mac; name = "$($names[$a])"; router = $a -eq $net.gateway
                random_mac = [bool]($mac -and ([Convert]::ToInt32($mac.Substring(0, 2), 16) -band 2))
                ports = [int[]]@($open | Where-Object { ($_ -split ':')[0] -eq $a } | ForEach-Object { ($_ -split ':')[1] })
            })
    }
    $risky = $false
    foreach ($item in $ServiceFindings) {
        # The router has its own check
        $hosts = @($Run.Devices | Where-Object { $_.ports -contains $item.Port -and -not $_.router })
        if ($item.Probe) { $hosts = @($hosts | Where-Object { & $item.Probe $_.ip }) }
        if (-not $hosts) { continue }
        $risky = $true
        Add-Finding $item.Status $item.Title "$(@($hosts | ForEach-Object { if ($_.name) { "$($_.ip) ($($_.name))" } else { $_.ip } }) -join ', '). $($item.Why)" $item.Fix
    }
    if (-not $risky) { Add-Finding ok 'No risky services found' }
    Add-Finding skipped 'Duplicate addresses not checked' 'Windows hides the raw replies this needs.' 'On Linux, homecheck.py with sudo checks for them.'
    $unnamed = @($Run.Devices | Where-Object { -not $_.name }).Count
    Add-Finding info "$(Format-Count $Run.Devices.Count 'device') on your network" $(if ($unnamed) { "$unnamed have no name in DNS." } else { '' }) 'Look down the list. Rename or remove anything you do not recognize.'
}

function Read-Wifi {
    <# Every radio Windows can see, one row each, and the connection in use. Reads netsh, whose labels are only in English on English Windows. #>
    $rows, $current, $ssid, $auth, $cipher = @(), @{ Ssid = ''; Signal = 0; Channel = '' }, '', '', ''
    $status = @(netsh.exe wlan show interfaces)
    foreach ($line in $status) {
        if ($line -match '^\s*SSID\s*:\s?(.+)$') { $current.Ssid = Format-Text $Matches[1].Trim() }
        elseif ($line -match '^\s*Signal\s*:\s*(\d+)%') { $current.Signal = [int]$Matches[1] }
        elseif ($line -match '^\s*Channel\s*:\s*(\d+)') { $current.Channel = $Matches[1] }
    }
    foreach ($line in (netsh.exe wlan show networks mode=bssid)) {
        if ($line -notmatch '^\s*(\S.*?)\s*:\s?(.*)$') { continue }
        $key, $value = $Matches[1], $Matches[2].Trim()
        switch -Regex ($key) {
            '^SSID \d+$' { $ssid = Format-Text $value }
            '^Authentication$' { $auth = $value }
            '^Encryption$' { $cipher = $value }
            '^BSSID \d+$' { $rows += [pscustomobject]@{ Ssid = $ssid; Security = $auth; Cipher = $cipher; Signal = 0; Channel = 0; Band = '' } }
            '^Signal$' { $rows[-1].Signal = [int]($value -replace '\D') }
            '^Channel$' { $rows[-1].Channel = [int]($value -replace '\D.*') }
            '^Band$' { $rows[-1].Band = $value }
        }
    }
    @{ Rows = $rows; Current = $current; Message = $status -join ' ' }
}

function Test-Wifi {
    try { $wifi = Read-Wifi } catch { return Add-Finding skipped 'Wi-Fi not checked' 'Windows could not list Wi-Fi networks.' }
    if (-not $wifi.Rows) {
        if ($wifi.Message -notmatch 'location' -and -not $Run.Net.wireless) { return Add-Finding skipped 'Wi-Fi not checked' 'No Wi-Fi radio here, or it is off.' }
        # Windows 11 24H2 and later keep Wi-Fi details from apps without Location access
        return Add-Finding skipped 'Wi-Fi not checked' 'Windows needs Location turned on before it lists Wi-Fi networks.' `
            'Settings > Privacy & security > Location: turn on Location services and let desktop apps use it. Then run -Only wifi.'
    }
    $mine = @(@($Ssid) + $wifi.Current.Ssid | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $mine) { return Add-Finding skipped 'Not on Wi-Fi' 'Add -Ssid YourNetwork to check it from here.' }
    foreach ($name in $mine) {
        $radios = @($wifi.Rows | Where-Object { $_.Ssid -ceq $name })
        if (-not $radios) { Add-Finding info "$name is not in range"; continue }
        $kinds = @($radios | ForEach-Object { $_.Security } | Sort-Object -Unique)
        $before = $Run.Findings.Count
        if (@($radios | Where-Object { $_.Security -match '^Open' -and $_.Cipher -match '^None' }).Count) { Add-Finding problem "$name has no password" '' 'Turn on WPA2 or WPA3.' }
        if (@($radios | Where-Object { "$($_.Security) $($_.Cipher)" -match 'WEP' }).Count) { Add-Finding problem "$name uses WEP" 'It can be cracked in minutes.' 'Switch to WPA2 or WPA3.' }
        elseif (@($radios | Where-Object { $_.Security -match '^WPA-' -or $_.Cipher -match 'TKIP' }).Count) {
            Add-Finding check "$name still allows old WPA or TKIP" 'Weak, and it caps speed at 54 Mb/s.' 'Set WPA2 with AES, or WPA2/WPA3.'
        }
        if ($kinds.Count -gt 1) { Add-Finding check "Radios named $name use different security" ($kinds -join ' / ') 'One access point is set differently, or it is not yours.' }
        if ($name -ceq $wifi.Current.Ssid -and $wifi.Current.Signal -and $wifi.Current.Signal -lt 45) {
            $best = ($radios | Measure-Object Signal -Maximum).Maximum
            Add-Finding check "Weak signal here ($($wifi.Current.Signal)%)" "Channel $($wifi.Current.Channel). The strongest radio with this name is at $best%." 'Move closer or add an access point. If a stronger one is in range, turn Wi-Fi off and on.'
        }
        # 6 GHz reuses the low channel numbers, so trust the band when Windows gives one
        $odd = @($radios | Where-Object { ($_.Band -match '^2\.4' -or (-not $_.Band -and $_.Channel -le 14)) -and $_.Channel -notin 0, 1, 6, 11 } | ForEach-Object { $_.Channel } | Sort-Object -Unique)
        if ($odd) { Add-Finding check "$name is on 2.4 GHz channel $($odd -join ', ')" 'It overlaps two of the usual channels, so it gets interference from both.' 'Use 1, 6 or 11.' }
        if ($Run.Findings.Count -eq $before) { Add-Finding ok "$name looks fine" "$($kinds -join ' / '), $(Format-Count $radios.Count 'radio') in range." }
    }
}


# ---------- Guest and IoT isolation ----------
function Test-Guest {
    <# Run from the guest or IoT network. Tries everything the last main-network report found. #>
    $Run.Check, $net, $last = 'guest', $Run.Net, (Read-LastReport)
    $targets, $routers, $asked = [ordered]@{}, @($net.gateway), @(Split-List $IsolatedFrom)
    foreach ($item in $asked) {
        $name, $port = $item -split ':'
        $targets[$name] = @(@($targets[$name]) + $(if ($port) { [int]$port } else { $GuestPorts }) | Where-Object { $_ })
    }
    $devices = if ($last) { @($last.devices) } else { @() }
    if (-not $asked) {
        foreach ($d in $devices) {
            if ($d.router) { $routers += $d.ip }                # it answers on every network, so only its admin pages count
            else { $targets[$d.ip] = if (@($d.ports).Count) { @($d.ports) } else { $GuestPorts } }
        }
    }
    if (-not $targets.Count) {
        return Add-Finding skipped 'Nothing to test against' 'Run a normal check from your main network first, or use -IsolatedFrom 192.168.1.10,fileserver.local:445.'
    }
    if ($last -and -not $asked -and (Test-Overlap $Run.Subnet (Get-Subnet $last.network.lan))) {
        return Add-Finding skipped 'This is still your main network' "$($net.lan) is where the last report was made." 'Join the guest or IoT Wi-Fi, then run it with -Guest again.'
    }
    $jobs = @(foreach ($name in $targets.Keys) { foreach ($p in $targets[$name] | Sort-Object -Unique) { "${name}:$p" } })
    $reached = @(Find-OpenPort $jobs 1500)
    $names = @{}
    foreach ($d in $devices) { $names[$d.ip] = $d.name }
    if ($reached) {
        $lines = @($reached | Group-Object { ($_ -split ':')[0] } | ForEach-Object {
                $open = @($_.Group | ForEach-Object { $p = [int]($_ -split ':')[1]; if ($DevicePorts[$p]) { $DevicePorts[$p] } else { $p } }) -join ', '
                "$($_.Name)$(if ($names[$_.Name]) { " ($($names[$_.Name]))" }) on $open"
            })
        Add-Finding problem "This network can reach $(Format-Count $lines.Count 'device') on your main network" "$($lines -join '; ')." `
            'Add a block rule from this network to the main one. With a Firewalla as the router, that rule goes on the Firewalla and not in Omada.'
    } else {
        $replies = Send-Ping @($targets.Keys) 2
        $pings = @($targets.Keys | Where-Object { $replies[$_].Count })
        if ($pings) { Add-Finding check 'Ports are blocked, but pings get through' ($pings -join ', ') 'A block-all rule is cleaner than blocking single ports.' }
        else { Add-Finding ok 'Isolated from your main network' "Tried $(Format-Count $jobs.Count 'port') on $(Format-Count $targets.Count 'device'). None answered." }
    }
    $admin = @(Find-OpenPort @(foreach ($r in $routers | Sort-Object -Unique) { foreach ($p in $RouterPorts.Keys | Sort-Object) { "${r}:$p" } }) 1000)
    if ($admin) {
        $lines = @($admin | Group-Object { ($_ -split ':')[0] } | ForEach-Object { "$($_.Name): $(@($_.Group | ForEach-Object { $RouterPorts[[int]($_ -split ':')[1]].Name }) -join ', ')" })
        Add-Finding check "This network can reach the router's admin services" "$($lines -join '; ')." 'Allow only DNS and DHCP to the router from guest and IoT networks.'
    }
    if ($Run.Subnet.Size -le $MaxHosts) {
        $others = @((Find-Device $Run.Subnet).Keys | Where-Object { $_ -notin $net.gateway, $net.ip } | Sort-Object { ConvertTo-Number $_ })
        if ($others) {
            Add-Finding check "$(Format-Count $others.Count 'other device') $(if ($others.Count -eq 1) { 'is' } else { 'are' }) visible here" (@($others | Select-Object -First 10) -join ', ') `
                'Turn on client isolation for guests. IoT gear sometimes needs to see each other.'
        }
    }
}


# ---------- Reports ----------
function Read-LastReport {
    <# The newest saved report from the main network, or nothing. #>
    if (-not (Test-Path -LiteralPath $Reports)) { return }
    foreach ($file in Get-ChildItem -LiteralPath $Reports -Filter 'homecheck-2*.json' | Sort-Object Name -Descending) {
        try {
            $report = [IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json
            if ($report.tool -ne 'homecheck' -or -not (Get-Subnet $report.network.lan)) { continue }
            $day = $file.Name.Substring(10, 8)
            $report | Add-Member day "$($day.Substring(0, 4))-$($day.Substring(4, 2))-$($day.Substring(6, 2))" -Force
            return $report
        } catch { continue }
    }
}

function Compare-Report($Last) {
    <# Note new devices, newly opened ports and new port mappings since the last report. #>
    if (-not $Last -or $Last.network.lan -ne $Run.Net.lan) { return }
    $Run.Check, $when = 'changes', $Last.day
    $key = { param($d) if ($d.mac) { $d.mac } else { $d.ip } }
    $old = @{}
    foreach ($d in @($Last.devices)) { if ($d) { $old[(& $key $d)] = $d } }
    if ($old.Count -and $Run.Devices.Count) {
        $fresh = @($Run.Devices | Where-Object { -not $old.ContainsKey((& $key $_)) })
        if ($fresh) {
            $text = @($fresh | Select-Object -First 15 | ForEach-Object { "$($_.ip)$(if ($_.name) { " $($_.name)" })$(if ($_.random_mac) { ' (made-up hardware address, often a phone or container)' })" }) -join ', '
            Add-Finding check "$(Format-Count $fresh.Count 'new device') since $when" $text 'Make sure you know what each one is.'
        }
        foreach ($d in $Run.Devices) {
            $before = $old[(& $key $d)]
            $extra = @($d.ports | Where-Object { $before -and $_ -notin @($before.ports) })
            if ($extra) { Add-Finding check "$(if ($d.name) { $d.name } else { $d.ip }) opened something new since $when" (@($extra | ForEach-Object { if ($DevicePorts[$_]) { $DevicePorts[$_] } else { $_ } }) -join ', ') }
        }
    }
    $known = @($Last.mappings | Where-Object { $_ } | ForEach-Object { "$($_.protocol) $($_.outside) to $($_.to)" })
    $fresh = @($Run.Mappings | ForEach-Object { "$($_.protocol) $($_.outside) to $($_.to)" } | Where-Object { $_ -notin $known })
    if ($fresh) { Add-Finding check "New UPnP port since $when" ($fresh -join '; ') }
}

function ConvertTo-Report {
    <# The report as JSON, in the same shape homecheck.py writes. #>
    $now = [DateTimeOffset]::Now.ToString("yyyy-MM-dd'T'HH:mm:sszzz", [Globalization.CultureInfo]::InvariantCulture)
    ConvertTo-Json -Depth 6 -InputObject ([ordered]@{
            tool = 'homecheck'; version = $Version; time = $now; guest = [bool]$Guest; network = $Run.Net
            findings = $Run.Findings.ToArray(); devices = $Run.Devices.ToArray(); mappings = [object[]]@($Run.Mappings)
        })
}

function Save-Report([string]$Text) {
    <# Write the report file and return its path. #>
    [void][IO.Directory]::CreateDirectory($Reports)
    $stamp = [datetime]::Now.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
    $path = Join-Path $Reports "homecheck-$(if ($Guest) { 'guest-' })$stamp.json"
    [IO.File]::WriteAllText($path, $Text)
    $path
}

function Show-Report {
    $colors = [ordered]@{ problem = 'Red'; check = 'Yellow'; info = 'Cyan'; ok = 'Green'; skipped = 'DarkGray' }
    $count = @{}
    foreach ($status in $colors.Keys) {
        $group = @($Run.Findings | Where-Object { $_.status -eq $status })
        $count[$status] = $group.Count
        foreach ($f in $group) {
            Write-Host $status.ToUpper().PadRight(8) -ForegroundColor $colors[$status] -NoNewline
            Write-Host " $($f.title)"
            if ($f.detail) { Write-Host (' ' * 9 + $f.detail) }
            if ($f.fix) { Write-Host (' ' * 9 + $(if ($status -in 'problem', 'check') { 'Fix: ' }) + $f.fix) }
        }
    }
    Write-Host "`n$(Format-Count $count.problem 'problem'), $($count.check) to look at, $($count.ok) fine, $($count.skipped) skipped."
}


# ---------- Command line ----------
function Invoke-HomeCheck {
    <# Run the checks the options ask for. Sets $ExitCode: 0 fine, 1 problems found, 2 could not run. #>
    $script:ExitCode = 2
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        return Write-Host 'This PC limits what PowerShell scripts can do (constrained language mode), so HomeCheck cannot run here.'
    }
    if ($List) {
        foreach ($name in $Checks.Keys) {
            $notes = @(if ($Checks[$name].Internet) { 'needs internet' }; if ($Checks[$name].Optional) { "only with -$($name.Substring(0, 1).ToUpper())$($name.Substring(1))" }) -join ', '
            Write-Host ('{0,-12} {1}{2}' -f $name, $Checks[$name].About, $(if ($notes) { "  ($notes)" }))
        }
        $script:ExitCode = 0
        return
    }
    $wanted, $unwanted = @(Split-List $Only), @(Split-List $Skip)
    $unknown = @($wanted + $unwanted | Where-Object { $_ -notin @($Checks.Keys) })
    if ($unknown) { return Write-Host "Unknown check: $($unknown -join ', '). Choose from $(@($Checks.Keys) -join ', ')." }
    $wrong = @(Split-List $Lan | Where-Object { -not (Get-Subnet $_) })
    if ($wrong) { return Write-Host "Not a network: $($wrong -join ', '). Use a form like 192.168.30.0/24." }

    # Older .NET defaults to TLS 1.0, and some routers mishandle the Expect header
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::Expect100Continue = $false

    $connection = Get-Connection
    if (-not $connection) { return Write-Host 'No network connection with a router was found. Join your network and check that this PC gets an address (ipconfig).' }
    $script:Run = New-Run $connection
    $net = $Run.Net
    if (-not $Json) {
        $kind = if ($net.wireless) { 'Wi-Fi' } elseif ($net.speed) { "wired, $($net.speed) Mb/s" } else { 'wired' }
        Write-Host "HomeCheck $Version   $($net.ip)/$($net.prefix) on $($net.iface) ($kind)   router $($net.gateway)`n"
    }

    if ($Guest) { $null = Test-Guest }
    else {
        $names = @($Checks.Keys | Where-Object { if ($wanted) { $_ -in $wanted } else { $_ -notin $unwanted -and (-not $Checks[$_].Optional -or $Bufferbloat) } })
        foreach ($name in $names) {
            $item, $Run.Check = $Checks[$name], $name
            if (-not $Json) { Write-Progress -Activity 'HomeCheck' -Status $item.About -PercentComplete (100 * [array]::IndexOf($names, $name) / $names.Count) }
            if ($item.Internet -and -not (Test-Online)) { Add-Finding skipped "$($item.About): not checked" 'No internet from this computer.'; continue }
            try { $null = & $item.Run } catch { Add-Finding skipped "$($item.About): could not finish" "Line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" }   # one broken check should not end the run
        }
        if ($Run.Online -eq $false) {
            $Run.Check = 'nat'
            Add-Finding problem 'No internet from this computer' 'Local checks still ran.' 'Use Triage in the manual: Internet is down, local network works.'
        }
        Compare-Report (Read-LastReport)
        if (-not $Json) { Write-Progress -Activity 'HomeCheck' -Completed }
    }

    $report = ConvertTo-Report
    $script:ExitCode = [int](@($Run.Findings | Where-Object { $_.status -eq 'problem' }).Count -gt 0)
    if ($Json) { $report } else { Show-Report }
    if ($NoSave -or $wanted) { return }
    try {
        $path = Save-Report $report
        if (-not $Json) { Write-Host "Saved $path`nOpen it in the manual under Home. It lists your devices, so keep it private." }
    } catch { if (-not $Json) { Write-Host "Could not save the report: $($_.Exception.Message)" } }
}

# Dot-source this file to load the functions without running anything. The tests do.
if ($MyInvocation.InvocationName -ne '.') {
    try { Invoke-HomeCheck } catch { Write-Host "HomeCheck stopped at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" -ForegroundColor Red }
    exit $ExitCode
}
