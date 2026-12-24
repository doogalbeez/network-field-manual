# Network Field Manual

[Open the manual](https://doogalbeez.github.io/network-field-manual/) · [Download everything](https://github.com/doogalbeez/network-field-manual/archive/refs/heads/main.zip) · [NetKit alone](https://github.com/doogalbeez/network-field-manual/raw/refs/heads/main/downloads/NetKit.zip)

## Three independent components

| Component | Start here | Use |
|---|---|---|
| [Manual](Manual/) | Open Manual/index.html in any modern browser | Learn, ask a question, follow guided triage or use the calculator. No installation required. |
| [NetKit](NetKit/) | Run NetKit/Get-NetKit.cmd on Windows | Build and maintain portable network tools, import a local download or sync to a USB data partition. |
| [HomeCheck](HomeCheck/) | Windows: double-click HomeCheck/Windows/HomeCheck.cmd. Linux: python3 HomeCheck/homecheck.py | Find common gotchas on a home network. Read-only. |

The root page forwards existing bookmarks to the manual. For offline phone use, install the site from Safari, open it once online and check for the offline indicator. Test in airplane mode. The GitHub archive needs internet. Windows utilities download separately.

## Try a question

Open **Triage**. Type “Why did my switch port shut off?” and choose **Troubleshoot offline**. Common symptoms have checklists, commands and related lessons. Other questions use local article search. This does not inspect devices, confirm a diagnosis or run commands.

**GitHub Pages and USB** support offline troubleshooting and optional Google search. There is no API switch, key field or AI transport on the public page. A browser policy blocks page-initiated fetches. Google opens in a new tab only when enabled and clicked. Remove sensitive details before using any online feature.

**Optional AI** is available in a separate [private Cloudflare Worker](Private/README.md) or through the local helper. On a trusted computer with Python 3.10 or newer, run Manual/Start-Assistant.cmd or python3 -I Manual/assistant.py. Supply the key in the terminal or through OPENAI_API_KEY. In the new local tab, enable Ask OpenAI under Settings. Keep assistant-client.txt beside assistant.py. Close the terminal to stop the helper. The local helper uses gpt-6.1-terra unless OPENAI_MODEL is set. OpenAI retires models, so if answers stop, check [their deprecations page](https://developers.openai.com/api/docs/deprecations) and set a current name. Both assistants require separate API billing and send only your question as user content. Never place keys in this repository.

The status badge shows the browser's network state. AI connected means the last private assistant request succeeded. It is not a continuous connectivity test. These choices reset on reload. Planner values, ticked steps and the home checklist stay in this browser until you press Reset plan or clear its data.

## Check a home network

HomeCheck looks for double NAT, a second DHCP server, devices dodging your DNS, UPnP holes, risky services, half-working IPv6, stuck large packets, weak Wi-Fi settings and more. It changes nothing, tries no passwords and only scans private addresses up to a /22. Only scan networks you run.

There is one version per system. They run the same checks and write the same report, so the manual's **Home** tab opens either one.

| | Windows | Linux |
|---|---|---|
| Get it | [HomeCheck-Windows.zip](downloads/HomeCheck-Windows.zip), extract | [homecheck.py](HomeCheck/homecheck.py) |
| Run it | Double-click HomeCheck.cmd | python3 homecheck.py |
| Needs | Windows 10 or 11, no administrator rights | Python 3.9 or newer, no packages |
| From guest or IoT Wi-Fi | Menu 2, or HomeCheck.cmd -Guest | --guest |
| Lag on a busy line, up to 130 MB | Menu 3, or -Bufferbloat | --bufferbloat |
| Second DHCP server | Included | Add sudo |
| Duplicate addresses | Not possible, Windows hides the replies | Add sudo |
| Wi-Fi details | Windows 11 24H2 and later need Location turned on | Needs NetworkManager |
| Pick checks | -Only dns,upnp or -Skip lan | --only dns,upnp or --skip lan |
| Every option | Get-Help .\HomeCheck.ps1 -Full | --help |

Run it on your main network first. The guest check then tries everything that report found. Reports save to a reports folder beside the script, which Git ignores because they list your devices and public address. The Home tab also has a checklist for settings a script cannot see.

Tests: HomeCheck/Windows/Test-HomeCheck.ps1 and HomeCheck/test_homecheck.py. The Windows version has been run on simulated networks with a Windows build of PowerShell 7, and checked against Microsoft's command list for 5.1. It has not been run on a real Windows PC yet, so run its test script there first. That takes a few seconds and changes nothing.

## Combine for field use

1. Extract both folders together. Keep the folder names. To upgrade an older master, keep its files in NetKit, replace the four launcher/guide files and place Manual beside it. Review the scripts before use.
2. In Get-NetKit.cmd choose **1**, then **2** for Enterprise and **2** to build. Check Docs/LastRun.csv and signature warnings. **5** verifies the profile. **M** imports supported portable apps including MobaXterm. **S** imports Sysinternals. See [NetKit instructions](NetKit/README.txt).
3. **6** generates Docs/Inventory.json, text, CSV, HTML and a linked **NetKit/index.html** with an embedded inventory snapshot. If you only downloaded the HTML manual, put it in NetKit as index.html first. You can also select Inventory.json in any manual's NetKit tab for that session.
4. **8** previews and syncs to the USB data partition. Use **Field.cmd → L** or open **NetKit/index.html** on the USB. The NetKit tab shows the exported tool state and relative folders. Browser restrictions may limit opening folders. Use Field.cmd to browse them. WinPE without a browser can use Docs/Field-Guide.txt. Run 6 and 8 again after updates.
5. Keep linked HTML private. Review Apps and Extras for saved sessions, logs and keys. Only distribute software in accordance with vendor licenses. Verify driver and capture support on the intended hardware.

## Publishing

Publish the repository root. Keep the manual self-contained. After editing NetKit, refresh downloads/NetKit.zip with only the four tracked NetKit files. After editing HomeCheck/Windows, refresh downloads/HomeCheck-Windows.zip with its three files. Bump VERSION in sw.js for site changes. Keep field copies outside the published checkout. The local helper and Google are optional. No API key is required for the published site.

Use **Triage → Source review and corrections** for the December 18, 2026 review scope and source links. Test configuration changes on representative lab hardware first.
