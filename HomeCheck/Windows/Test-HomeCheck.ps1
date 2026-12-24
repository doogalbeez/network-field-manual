#requires -Version 5.1

<#
.SYNOPSIS
Tests HomeCheck.ps1 against made-up networks. Takes a few seconds, sends nothing off this PC and changes no settings.
.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File Test-HomeCheck.ps1
#>
. (Join-Path $PSScriptRoot 'HomeCheck.ps1') -Lan '8.8.8.0/24,10.0.0.0/8'     # both should be refused by the scan
$OnWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
$Passed, $Failed = 0, 0


# ---------- Test helpers ----------
function Test-Case([string]$Name, [scriptblock]$Body) {
    # Functions defined inside a body replace the real ones for that test only
    try { $null = & $Body; $script:Passed++; Write-Host "ok     $Name" -ForegroundColor Green }
    catch { $script:Failed++; Write-Host "FAILED $Name`n       line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" -ForegroundColor Red }
}

function Assert-Same($Actual, $Expected) {
    $got, $want = (@($Actual) -join ' | '), (@($Expected) -join ' | ')
    # Ordinal, because -ceq skips over hidden control characters
    if (-not [string]::Equals($got, $want, 'Ordinal')) { throw "expected [$want] but got [$got]" }
}

function New-TestRun([hashtable]$Facts = @{}) {
    $net = [ordered]@{
        iface = 'Ethernet'; ip = '192.168.1.20'; prefix = 24; gateway = '192.168.1.1'; mac = 'aa:bb:cc:00:00:01'; dns = [string[]]'192.168.1.1'
        wireless = $false; vpn = ''; speed = 1000; duplex = ''; defaults = [string[]]'Ethernet via 192.168.1.1'; v6 = [string[]]@(); v6_routers = [string[]]@()
        lan = '192.168.1.0/24'; public = ''; wan = ''
    }
    foreach ($name in $Facts.Keys) { $net[$name] = $Facts[$name] }
    $made = New-Run @{ Net = $net; Subnet = Get-Subnet $net.lan; Adapter = $null; LeaseFrom = '192.168.1.1' }
    $made.Online = $true
    $made
}

function Get-Titles([string]$Status = '*') {
    @($Run.Findings | Where-Object { $_.status -like $Status } | ForEach-Object { $_.title })
}


# ---------- Reading what devices send ----------
Test-Case 'Networks and private addresses' {
    Assert-Same (Get-Subnet '192.168.1.77/22').Text '192.168.0.0/22'
    Assert-Same @('banana', '300.1.1.0/24', '10.0.0.0/33' | ForEach-Object { Get-Subnet $_ }).Count 0
    Assert-Same @('10.1.2.3', '172.31.0.1', '172.32.0.1', '100.64.0.1', '100.128.0.1', '8.8.8.8', 'fe80::1%5', 'fd00::1', '2606:4700::1' | ForEach-Object { Test-PrivateAddress $_ }) `
        @($true, $true, $false, $true, $false, $false, $true, $true, $false)
}

Test-Case 'DNS reply with compressed names' {
    $question = [byte[]](7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1)                     # example.com
    $cname = [byte[]](192, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, 119, 119, 119, 192, 12)
    $a = [byte[]](192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
    $ptr = [byte[]](192, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, 6, 3, 110, 97, 115, 192, 20)
    $reply = [byte[]]([byte[]](0, 1, 129, 128, 0, 1, 0, 3, 0, 0, 0, 0) + $question + $cname + $a + $ptr)
    Assert-Same (ConvertFrom-DnsReply $reply) @('93.184.216.34', 'nas.com')
    Assert-Same @(ConvertFrom-DnsReply ([byte[]]$reply[0..40])).Count 0                                           # cut short, so nothing complete
}

Test-Case 'DHCP offer' {
    $d = New-Object byte[] 280
    $d[0], $d[4], $d[5], $d[6], $d[7] = 2, 9, 8, 7, 6
    [Array]::Copy([byte[]](192, 168, 1, 50), 0, $d, 16, 4)
    $options = [byte[]](53, 1, 2, 54, 4, 192, 168, 1, 1, 0, 3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1, 1, 8, 8, 8, 8, 255)
    [Array]::Copy($options, 0, $d, 240, $options.Length)
    $offer = ConvertFrom-DhcpOffer $d ([byte[]](9, 8, 7, 6)) '192.168.1.99'
    Assert-Same @($offer.Server, $offer.Address, $offer.Gateway, ($offer.Dns -join ',')) @('192.168.1.1', '192.168.1.50', '192.168.1.1', '192.168.1.1,8.8.8.8')
    Assert-Same @(ConvertFrom-DhcpOffer $d ([byte[]](1, 1, 1, 1)) '192.168.1.99').Count 0                         # an answer to someone else
}

Test-Case 'UPnP pages' {
    function Read-Web($Url, $Body, $SoapAction, $Timeout, [switch]$Direct) {
        if (-not $Body) {
            return "$dtd<root xmlns='urn:x'><device><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>$control</controlURL></service></device></root>"
        }
        if ($SoapAction -match 'GetExternal') { return "<r><NewExternalIPAddress>$wan</NewExternalIPAddress></r>" }
        if ($Body -match '>0<') { '<r><NewExternalPort>32400</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>32400</NewInternalPort><NewInternalClient>192.168.1.5</NewInternalClient><NewPortMappingDescription>Plex</NewPortMappingDescription></r>' }
    }
    $dtd, $control, $wan = '', '/ctl', '23.45.67.50'
    $router = Read-UpnpRouter 'http://192.168.1.1:5000/root.xml'
    Assert-Same @($router.Wan, $router.Mappings.Count, $router.Mappings[0].to, $router.Mappings[0].name) @('23.45.67.50', 1, '192.168.1.5:32400', 'Plex')
    $wan = '0.0.0.0'
    Assert-Same (Read-UpnpRouter 'http://192.168.1.1:5000/root.xml').Wan ''                                       # the router does not know
    $control = 'http://203.0.113.9/steal'
    Assert-Same @(Read-UpnpRouter 'http://192.168.1.1:5000/root.xml').Count 0                                     # points somewhere else
    $dtd, $control = '<!DOCTYPE r [<!ENTITY a "b">]>', '/ctl'
    Assert-Same @(Read-UpnpRouter 'http://192.168.1.1:5000/root.xml').Count 0
}

Test-Case 'ARP table' {
    $Run = New-TestRun
    function arp.exe {
        '', 'Interface: 192.168.1.20 --- 0xb', '  Internet Address      Physical Address      Type', '  192.168.1.1           A8-AA-AA-00-00-01     dynamic   ',
        '  192.168.1.255         ff-ff-ff-ff-ff-ff     static    '
    }
    $table = Read-ArpTable
    Assert-Same @($table.Count, $table['192.168.1.1']) @(2, 'a8:aa:aa:00:00:01')
}


# ---------- Decisions ----------
Test-Case 'Cable speed, duplex and VPN' {
    function Get-Duplex { $duplex }
    foreach ($case in @(@{}, 'full', 'Wired link is 1000 Mb/s'), @(@{ speed = 100 }, 'full', 'The wired link is only 100 Mb/s'), @(@{ speed = 100 }, 'half', 'The wired link is half duplex'),
        @(@{ vpn = 'Work VPN'; wireless = $true }, '', 'This computer is on a VPN')) {
        $Run, $duplex = (New-TestRun $case[0]), $case[1]
        Test-Link
        if ((Get-Titles) -notcontains $case[2]) { throw "missing: $($case[2])" }
    }
}

Test-Case 'Lost and slow pings' {
    function Send-Ping($Address, $Count) {
        $times = @{}
        $times['192.168.1.1'] = [double[]]@(@($ms) * (30 - $lostRouter)); $times[$PingTarget] = [double[]]@(@(9) * (30 - $lostNet))
        $times
    }
    foreach ($case in @(0, 0, 1, 'Clean path to your router', 'Clean path to the internet'), @(12, 12, 1, 'Heavy packet loss to your router', 'Heavy packet loss to the internet'),
        @(9, 0, 1, 'The router skips some pings', 'Clean path to the internet'), @(0, 3, 1, 'Clean path to your router', 'Some packet loss to the internet'),
        @(0, 0, 40, 'The router is slow to answer', 'Clean path to the internet'), @(30, 0, 1, 'No ping reply from your router', 'Clean path to the internet')) {
        $Run, $lostRouter, $lostNet, $ms = (New-TestRun), $case[0], $case[1], $case[2]
        Test-Latency
        Assert-Same (Get-Titles) $case[3..4]
    }
}

Test-Case 'Packet size limits' {
    function Send-Probe($Address, $Probe) {
        , @(foreach ($p in $Probe) { if ($p.Size -le $limit) { @{ Status = 'Success' } } elseif ($told) { @{ Status = 'PacketTooBig' } } else { @{ Status = 'TimedOut' } } })
    }
    foreach ($case in @(1472, $true, 'Full-size packets get through'), @(1464, $true, 'Largest packet is 1492 bytes'), @(1372, $true, 'Largest packet is 1400 bytes'),
        @(1385, $false, 'Packets over 1413 bytes vanish'), @(0, $false, 'Packet size test needs ping, and something is blocking it')) {
        $Run, $limit, $told = (New-TestRun), $case[0], $case[1]
        Test-Mtu
        Assert-Same (Get-Titles) $case[2]
    }
}

Test-Case 'Double NAT and carrier NAT' {
    function Get-PublicAddress { '23.45.67.50' }
    function Read-NatPmp { $wan }
    function Get-FirstHop { , [string[]]$hops }
    foreach ($case in @(@('192.168.1.1', '100.70.0.1'), '', 'Your ISP is sharing one public address (carrier NAT)'), @(@('192.168.1.1', '192.168.100.1'), '192.168.100.2', 'Two devices are doing NAT'),
        @(@('192.168.1.1', '10.20.0.1', '8.0.0.1'), '', 'There may be a second router in the path'), @(@('192.168.1.1', '10.20.0.1'), '23.45.67.50', 'No double NAT'),
        @(@('192.168.1.1', '', '8.0.0.1'), '', 'No sign of double NAT')) {
        $Run, $hops, $wan = (New-TestRun), $case[0], $case[1]
        $Run.Upnp = @{}
        Test-Nat
        Assert-Same (Get-Titles) $case[2]
    }
}

Test-Case 'DNS answers' {
    function Invoke-DnsQuery($Question, $Timeout, $Tries) {
        , @(foreach ($q in $Question) {
                if ($q.Server -in $silent) { $null } elseif ($q.Name -like 'hc-*') { @{ Answers = $made; Ms = 1 } }
                elseif ($q.Name -like '10-11*') { @{ Answers = @('10.11.12.13'); Ms = 1 } } else { @{ Answers = @('23.45.80.80'); Ms = 1 } }
            })
    }
    $public = '1.1.1.1', '8.8.8.8'
    foreach ($case in @(@(), @(), 'DNS is intercepted by your router'), @(@($UnusedDns), @(), 'Devices can go around your DNS'), @((@($UnusedDns) + $public), @(), 'Outside DNS servers are blocked'),
        @(@($UnusedDns), @('9.8.7.6'), 'Failed lookups are being rewritten')) {
        $Run, $silent, $made = (New-TestRun), $case[0], $case[1]
        Test-Dns
        if ((Get-Titles) -notcontains $case[2]) { throw "missing: $($case[2])" }
    }
    $Run, $silent = (New-TestRun @{ dns = [string[]]('192.168.1.9', '192.168.1.1', '8.8.8.8') }), @('192.168.1.9')
    Test-Dns
    Assert-Same (Get-Titles)[0..1] @('A DNS server is not answering: 192.168.1.9', "This computer mixes your router's DNS with a public one")
}

Test-Case 'Second DHCP server' {
    function Get-DhcpOffer { if ($null -ne $offers) { , @($offers) } }
    function Read-ArpTable { @{ '192.168.1.1' = 'a8:aa:aa:00:00:01' } }
    function Send-Ping { }
    $router = [pscustomobject]@{ Server = '192.168.1.1'; Gateway = '192.168.1.1'; Dns = @('192.168.1.1') }
    $rogue = [pscustomobject]@{ Server = '192.168.1.200'; Gateway = '192.168.1.200'; Dns = @('192.168.1.1', '8.8.8.8') }
    foreach ($case in @(@($router), '192.168.1.1', @('One DHCP server')), @(@($router, $rogue), '192.168.1.1', @('2 DHCP servers are answering')),
        @(@($rogue), '192.168.1.1', @('DHCP hands out a different gateway than this computer uses', 'DHCP hands out your router and a public DNS server', 'This address came from a different DHCP server', 'One DHCP server')),
        @(@(), '192.168.1.1', @('No DHCP server answered the test')), @(@(), '', @('No DHCP server answered')), @($null, '', @('A second DHCP server: not checked'))) {
        $Run, $offers = (New-TestRun), $case[0]
        $Run.LeaseFrom = $case[1]
        Test-Dhcp
        Assert-Same (Get-Titles) $case[2]
    }
}

Test-Case 'Wi-Fi from netsh' {
    function netsh.exe {
        if ($args[2] -eq 'interfaces') {
            if ($denied) { return 'There is 1 interface on the system:', 'Network shell commands need location permission to access WLAN information.' }
            return '    State                  : connected', '    SSID                   : Home: Upstairs', '    AP BSSID               : 11:22:33:44:55:66', '    Channel                : 44', '    Signal                 : 38%'
        }
        if (-not $denied) {
            'SSID 1 : Home: Upstairs', '    Authentication          : WPA2-Personal', '    Encryption              : CCMP', '    BSSID 1                 : 11:22:33:44:55:66', '         Signal             : 38%', '         Band               : 5 GHz',
            '         Channel            : 44', '             Channel Utilization:        20 (7 %)', '    BSSID 2                 : 11:22:33:44:55:67', '         Signal             : 71%', '         Band               : 2.4 GHz', '         Channel            : 3',
            'SSID 2 : Home: Upstairs', '    Authentication          : WPA-Personal', '    Encryption              : TKIP', '    BSSID 1                 : 11:22:33:44:55:68', '         Signal             : 60%', '         Band               : 6 GHz', '         Channel            : 5',
            'SSID 3 : Cafe', '    Authentication          : Open', '    Encryption              : None', '    BSSID 1                 : 11:22:33:44:55:69', '         Signal             : 90%', '         Channel            : 6'
        }
    }
    $Run, $denied = (New-TestRun @{ wireless = $true }), $false
    Test-Wifi
    Assert-Same (Get-Titles) @('Home: Upstairs still allows old WPA or TKIP', 'Radios named Home: Upstairs use different security', 'Weak signal here (38%)', 'Home: Upstairs is on 2.4 GHz channel 3')
    $Run, $Ssid = (New-TestRun), @('Cafe')
    Test-Wifi
    if ((Get-Titles) -notcontains 'Cafe has no password') { throw 'open network missed' }
    $Run, $denied = (New-TestRun @{ wireless = $true }), $true
    Test-Wifi
    if ($Run.Findings[0].detail -notmatch 'Location') { throw 'the Location block was not explained' }
}

Test-Case 'Devices and risky services' {
    function Find-Device($Network) { Assert-Same $Network.Text '192.168.1.0/24'; @{ '192.168.1.1' = 'a8:aa:aa:00:00:01'; '192.168.1.5' = 'a8:aa:aa:00:00:05'; '192.168.1.60' = 'da:aa:aa:00:00:06' } }
    function Find-OpenPort { '192.168.1.1:80', '192.168.1.5:1883', '192.168.1.5:2375', '192.168.1.60:23' }
    function Invoke-DnsQuery($Question) { , @(foreach ($q in $Question) { @{ Answers = @("evil$([char]27)[31mname.lan"); Ms = 1 } }) }
    function Test-DockerOpen { $true }
    function Test-MqttOpen { $false }
    $Run = New-TestRun
    Test-Lan
    Assert-Same (Get-Titles problem) @('Docker can be controlled by anyone on the LAN', 'Telnet is on')
    Assert-Same @(Get-Titles check).Count 0                                                                            # MQTT wanted a login, so it is not a finding
    Assert-Same @(Get-Titles skipped).Count 3                                                                          # two refused networks, and duplicate addresses
    Assert-Same @($Run.Devices | ForEach-Object { "$($_.ip) $($_.name) $($_.random_mac) $($_.ports -join ',')" }) `
        @('192.168.1.1 evil[31mname False 80', '192.168.1.5 evil[31mname False 1883,2375', '192.168.1.60 evil[31mname True 23')
    if ($Run.Devices[0].ports -isnot [array]) { throw 'one open port must still be a list in the report' }
}

Test-Case 'Guest isolation' {
    function Read-LastReport { ConvertFrom-Json '{"network":{"lan":"192.168.1.0/24"},"devices":[{"ip":"192.168.1.1","name":"router","router":true,"ports":[80]},{"ip":"192.168.1.5","name":"nas","router":false,"ports":[445,2375]}]}' }
    function Find-OpenPort([string[]]$Target) { $Target | Where-Object { $_ -in $reachable } }
    function Find-Device { @{} }
    function Send-Ping($Address) { $times = @{}; foreach ($a in $Address) { $times[$a] = @(if ($pings) { 1 }) }; $times }
    $guest = @{ ip = '192.168.30.7'; gateway = '192.168.30.1'; lan = '192.168.30.0/24' }
    foreach ($case in @(@('192.168.1.5:445', '192.168.30.1:80'), $true, @('This network can reach 1 device on your main network', "This network can reach the router's admin services")),
        @(@(), $true, @('Ports are blocked, but pings get through')), @(@(), $false, @('Isolated from your main network'))) {
        $Run, $reachable, $pings = (New-TestRun $guest), $case[0], $case[1]
        Test-Guest
        Assert-Same (Get-Titles) $case[2]
    }
    $Run = New-TestRun
    Test-Guest
    Assert-Same (Get-Titles) 'This is still your main network'
}

Test-Case 'Lag levels on a busy line' {
    $StreamWorker = { param($Url, $Upload, $Shared, $Number) $Shared["moved$Number"] += 5000000 }
    function Measure-Handshake($Seconds, $Streams) {
        if (-not $Streams) { return 10, 10, 10 }
        foreach ($s in $Streams) { [void]$s.Call.AsyncWaitHandle.WaitOne(5000) }
        1, 2, 3 | ForEach-Object { 10 + $added }
    }
    foreach ($case in @(250, 'Heavy lag during downloads'), @(60, 'Some lag during downloads'), @(5, 'Little lag during downloads')) {
        $Run, $added = (New-TestRun), $case[0]
        Test-Bufferbloat
        Assert-Same (Get-Titles)[0] $case[1]
    }
}


# ---------- Reports ----------
Test-Case 'Saved report and what changed since' {
    $Reports = Join-Path ([IO.Path]::GetTempPath()) "homecheck-test-$([guid]::NewGuid().ToString('N'))"
    $nas = [pscustomobject]@{ ip = '192.168.1.5'; mac = 'a8:aa:aa:00:00:05'; name = 'nas'; router = $false; random_mac = $false; ports = [int[]]@(445) }
    try {
        $Run = New-TestRun
        Add-Finding ok 'fine'
        $Run.Devices.Add($nas)
        $path = Save-Report (ConvertTo-Report)
        $raw = [IO.File]::ReadAllText($path)
        foreach ($part in '"ports":\s*\[\s*445\s*\]', '"mappings":\s*\[\s*\]', '"dns":\s*\[\s*"192.168.1.1"\s*\]', '"tool":\s*"homecheck"') { if ($raw -notmatch $part) { throw "report is missing $part" } }
        $last = Read-LastReport
        Assert-Same $last.day (Get-Date -Format 'yyyy-MM-dd')
        $Run = New-TestRun
        $nas.ip, $nas.ports = '192.168.1.6', [int[]]@(445, 2375)                                                      # same box, new address, new port
        $Run.Devices.Add($nas)
        $Run.Devices.Add([pscustomobject]@{ ip = '192.168.1.9'; mac = 'da:aa:aa:00:00:09'; name = ''; router = $false; random_mac = $true; ports = [int[]]@() })
        $Run.Mappings = @([pscustomobject]@{ outside = '32400'; protocol = 'TCP'; to = '192.168.1.6:32400'; name = 'Plex' })
        Compare-Report $last
        Assert-Same (Get-Titles) @("1 new device since $($last.day)", "nas opened something new since $($last.day)", "New UPnP port since $($last.day)")
    } finally { if (Test-Path -LiteralPath $Reports) { [IO.Directory]::Delete($Reports, $true) } }
}


# ---------- Real connections, on this PC only ----------
Test-Case 'Open and closed ports, and login checks' {
    # Pretend servers on two loopback addresses nothing else uses. The first lets anyone in, the second wants a login.
    $server = {
        param($Address, $Port, [byte[]]$Greeting, [byte[]]$Answer, $Shared)
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($Address), $Port)
        try { $listener.Start() } catch { $Shared["$Address $Port"] = 'busy'; return }
        $Shared["$Address $Port"] = 'ready'
        while (-not $Shared.Done) {
            if (-not $listener.Pending()) { Start-Sleep -Milliseconds 10; continue }
            $client = $listener.AcceptTcpClient()
            try {
                $stream, $buffer = $client.GetStream(), (New-Object byte[] 2000)
                $stream.ReadTimeout = 1000
                if ($Greeting.Length) { $stream.Write($Greeting, 0, $Greeting.Length) }
                if ($stream.Read($buffer, 0, 2000) -and $Answer.Length) { $stream.Write($Answer, 0, $Answer.Length) }
                Start-Sleep -Milliseconds 50
            } catch { } finally { $client.Close() }
        }
        $listener.Stop()
    }
    $ascii = [Text.Encoding]::ASCII
    $ok, $refused = "HTTP/1.1 200 OK`r`nContent-Length: 20`r`nConnection: close`r`n`r`n{`"ApiVersion`":`"1.46`"}", "HTTP/1.1 400 Bad Request`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    $open, $locked = '127.77.0.1', '127.77.0.2'
    $kit = @(   # address, port, what it says first, what it answers
        @($open, 6379, @(), $ascii.GetBytes("+PONG`r`n")), @($open, 1883, @(), [byte[]](32, 2, 0, 0)), @($open, 5900, $ascii.GetBytes("RFB 003.008`n"), [byte[]](2, 2, 1)), @($open, 2375, @(), $ascii.GetBytes($ok)),
        @($locked, 6379, @(), $ascii.GetBytes("-NOAUTH`r`n")), @($locked, 1883, @(), [byte[]](32, 2, 0, 5)), @($locked, 5900, $ascii.GetBytes("RFB 003.008`n"), [byte[]](1, 2)), @($locked, 2375, @(), $ascii.GetBytes($refused)))
    $shared = [hashtable]::Synchronized(@{ Done = $false })
    $shells = @(foreach ($k in $kit) { $shell = [powershell]::Create(); [void]$shell.AddScript($server).AddArgument($k[0]).AddArgument($k[1]).AddArgument([byte[]]$k[2]).AddArgument([byte[]]$k[3]).AddArgument($shared); [void]$shell.BeginInvoke(); $shell })
    try {
        for ($i = 0; $i -lt 200 -and $shared.Count -le $kit.Count; $i++) { Start-Sleep -Milliseconds 25 }
        if (@($shared.Values) -contains 'busy') { return Write-Host '       (something on this PC already uses one of these ports, so this part was skipped)' }
        Assert-Same (Find-OpenPort "${open}:6379", "${open}:6390", "${locked}:5900") @("${open}:6379", "${locked}:5900")
        foreach ($case in @($open, $true), @($locked, $false)) {
            Assert-Same @((Test-RedisOpen $case[0]), (Test-MqttOpen $case[0]), (Test-VncOpen $case[0]), (Test-DockerOpen $case[0])) @($case[1], $case[1], $case[1], $case[1])
        }
    } finally {
        $shared.Done = $true
        Start-Sleep -Milliseconds 100
        foreach ($shell in $shells) { $shell.Dispose() }
    }
}

if ($OnWindows) {
    # These read this PC's real settings, to prove the Windows parts work here
    Test-Case 'This PC: adapter, ARP table and Wi-Fi commands' {
        $connection = Get-Connection
        if (-not $connection) { return Write-Host '       (no network right now, so this part was skipped)' }
        $Run = New-Run $connection
        $net = $Run.Net
        Write-Host "       $($net.iface): $($net.ip)/$($net.prefix), router $($net.gateway), DNS $($net.dns -join ', '), $($net.speed) Mb/s, duplex [$(Get-Duplex)], DHCP from [$($Run.LeaseFrom)]"
        if (-not (Get-Subnet $net.lan) -or $net.mac -notmatch '^([0-9a-f]{2}:){5}[0-9a-f]{2}$' -or -not $net.dns) { throw 'some adapter details are missing' }
        $null = Send-Ping $net.gateway
        if (-not (Read-ArpTable)[$net.gateway]) { throw "the router is not in the ARP table" }
        $wifi = Read-Wifi
        Write-Host "       Wi-Fi: $($wifi.Rows.Count) radios listed, connected to [$($wifi.Current.Ssid)]"
    }
}

Write-Host "`n$Passed passed, $Failed failed on PowerShell $($PSVersionTable.PSVersion)."
exit [int]($Failed -gt 0)
