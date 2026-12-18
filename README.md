# Network Field Manual + NetKit

Use the same searchable manual on your phone, your Windows workstation and a MediCat USB. **Triage** helps narrow down an incident. **NetKit** connects seven common problems to the Windows field menu and related lessons. **Library**, **Diagrams**, **Planner**, **Controls** and the subnet calculator also work offline.

## Learn on a phone

Open the [GitHub Pages site](https://doogalbeez.github.io/network-field-manual/) in Safari, choose Share and Add to Home Screen. Open the installed site online once and wait for "saved for offline". Check it in airplane mode. The browser caches the reference, diagrams and calculator. Windows utilities and local reports stay on the PC or USB.

## Build a Windows kit

1. [Download the repository ZIP](https://github.com/doogalbeez/network-field-manual/archive/refs/heads/main.zip) and extract it to a writable local folder. Open **index.html** directly for the manual. No server or tool downloads are required to read it.
2. Review the scripts, then open **Get-NetKit.cmd** on Windows. Select **1**, then **2** for Enterprise. Select **2** again at the main menu to download missing packages. Check Docs/LastRun.csv and any signature warnings. Use **5** to verify the selected profile. Third-party software is downloaded separately under its own terms.
3. For manual downloads use **M** for supported portable apps or **S** for Sysinternals. Choose a clean ZIP or use **F** inside the import menu for a dedicated application folder. Remove personal settings and credentials before syncing. **6** regenerates the HTML, text and CSV inventory.
4. Choose **8** and enter the USB data partition letter. Check the preview before confirming. The destination is a NetKit subfolder. The manual and launchers can sync without any packages. Sync includes installed packages across profiles plus Apps and Extras. Close tools first. See [the operating guide](README.txt) for backups and limitations.
5. On the USB, open **Field.cmd** and press **L** or open **index.html** directly. Select **NetKit** to open the local inventory. If WinPE lacks a browser, use the text guide in Docs. Boot-test the tools, drivers and browser you need on the intended hardware.

## Upgrading an existing NetKit

Copy index.html, Get-NetKit.ps1, Get-NetKit.cmd, Field.cmd and README.txt together into your existing master. Keep your tools, manifests, backups and reports. Use **6**, then **8** to refresh the USB. The local HTML is a snapshot. Repeat after updating the manual. The online version updates independently.

## Maintaining the site

The root index.html contains the manual, field links and search index. Keep it self-contained for file access. Bump VERSION in sw.js after site changes so installed copies refresh. Publish from the repository root. Build personal kits outside your public checkout. Never commit generated inventories, third-party binaries, logs, packet captures, configuration exports or keys.

Configuration examples are templates. Validate them in a lab before production use.

## December 18, 2026 update · NetKit 3.2.1

Open **Triage → Source review and corrections** for the dated comparison, linked references and review limits. Selected topics include DHCP, shared addressing, Wi-Fi, UniFi recovery, Catalyst release selection, public TLS certificates and CMMC assessment requirements. The calculator handles point-to-point /31 and host /32 cases separately.

The Windows launcher now supplies its folder explicitly. The script resolves blank or omitted roots from the saved script path. Restart the manager after replacing the files. If an error recurs, capture the menu selection and script line number.

Verification covered PowerShell 7 startup and simulated imports, a directory-based USB sync and JavaScript tests for all articles, task plans, reachable triage nodes and IPv4 prefix lengths. Content checks were targeted. Windows PowerShell 5.1, physical WinPE boot and device configurations still require validation on the intended systems.
