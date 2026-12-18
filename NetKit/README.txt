NETKIT 4.0 / WINDOWS AND MEDICAT

NetKit works on its own. Run Get-NetKit.cmd, select a profile and build.
Press 6 for Docs\Inventory.html, Inventory.json, CSV and the text guide.
To link the manual, extract Manual and NetKit side by side or place the
downloaded manual in NetKit as index.html. Run 6. Open NetKit\index.html
or use L. Choose 8 to sync packages and the linked page to a USB.
For upgrades, replace launchers and README.txt, keep Tools and Docs,
and use the current Manual folder alongside NetKit. Never publish the
linked page. It embeds a snapshot of your inventory. The optional API
helper stays on your workstation and is not synced to the USB.

MANUAL APPLICATION IMPORT
Close the previous manager, then launch Get-NetKit.cmd and press M.
Select a numbered candidate or F to specify a tool ID and source path.
A ZIP imports its contents. An EXE imports just that file. For companion
DLLs or other resources choose F and a dedicated extracted folder.
Never select the entire Tools directory. Review private keys, saved
sessions and settings before importing and syncing. Prefer a clean ZIP.
Example from the NetKit directory
  Get-NetKit.cmd -ImportTool MobaXterm -SourcePath ".\Tools\MobaXterm"
  Get-NetKit.cmd -Only MobaXterm -Verify
  Get-NetKit.cmd -Profile Installed -Verify

M scans Tools recursively, skipping junctions, managed folders and
Sysinternals (use S). Supported portable IDs include MobaXterm, PuTTY
(all four files), TeraTerm, WinSCP, Tftpd64, iperf3, WinMTR, dhcptest,
DNSDataView, USBDeview, CurrPorts, NetworkInterfacesView, WifiInfoView,
WirelessNetWatcher, TCPView and PsPing. Only use trusted portable copies.
Menu 6 refreshes Docs\Inventory.html. Detected files need import before
verification or sync. The manager never runs downloaded programs.
Registered files go in the catalog path, e.g. Tools\Console\MobaXterm.
A different source folder stays in place. If the catalog folder already
contains unmanaged files it is backed up before replacement. A managed
folder cannot be re-imported over its existing baseline.
To replace a manual version, move its entire catalog folder outside
NetKit first, then import the new clean copy. Retain the old one until
verification succeeds. Filename checks, executable headers and a local
SHA256 baseline cannot establish publisher identity or completeness.
Updates leave registered manual packages alone, including imported
Sysinternals. -Only NAME -Force switches to the online package.
Profiles are unchanged. MobaXterm is in Complete and, after registration,
Installed. Sync uses all present managed packages.

NETKIT 4.0.0   |   LOCAL SYSINTERNALS IMPORT
Keep the existing Tools folder. Run Get-NetKit.cmd and press S, or use
Get-NetKit.cmd -ImportSysinternals. No downloads or profile change needed.

Use a trusted SysinternalsSuite.zip or dedicated extracted folder named
SysinternalsSuite or Sysinternals under Tools. If files are loose in Tools,
put the original ZIP there. Do not move the other tool folders.
If several copies exist, keep the one you want in the search locations.
Search order is Sysinternals, SysinternalsSuite, Sysinternals Suite, then
the Tools root (ZIP only). ZIP wins within each folder.
The import copies all files from the suite folder or ZIP. Review them first.
It checks for PsPing, TCPView and Process Explorer, records signatures
on Windows and builds a local SHA256 baseline. This does not certify the
publisher or prove every suite file is present. No executable is launched.
Existing unmanaged Tools\Sysinternals is backed up when replaced.
An already registered suite is verified without replacing its manifest.
Reopen Docs\Inventory.html and look for Sysinternals / Intact.
Standalone PsPing and TCPView have separate entries. Menu option 9
lists a profile, not the inventory. Use Installed for local verification.
Sync again with option 8 if the USB already has NetKit.

NETKIT 4.0.0  /  MEDICAT USB                               WINDOWS x64
=====================================================================
BUILD ONCE ON A CONNECTED WINDOWS PC
1. Extract the full NetKit folder somewhere writable, e.g. C:\Tools\NetKit.
   Review the scripts and follow your organization's execution policy.
   If Windows marks the archive as downloaded, check its origin before
   approving it in Properties. The launcher uses Windows PowerShell 5.1.
2. Double-click Get-NetKit.cmd. Press 1 then 2 for Enterprise. Press 2
   at the main menu to download and repair. Press 5 to verify that profile.
   Check Docs\LastRun.csv and Docs\MANUAL-DOWNLOADS.txt for failures.
3. Open Docs\Inventory.html. Filter by tool, profile or status. Its initial
   snapshot is empty of downloads. It updates after builds and syncs.
   Docs\Field-Guide.txt and Inventory.csv work without a browser.
4. Prepare Wireshark and any extra drivers below. Close tools before sync.
5. Choose 8, enter the USB DATA partition letter (e.g. E), review the
   preview, then type SYNC. No installation or partition changes are needed.
6. Open E:\NetKit\Field.cmd on the USB. Press 9 to check installed packages.
   To detect a completely missing package, also verify your intended
   profile on the USB. Test booting and run the tools you need in MediCat.

PROFILES  /  The manager starts on Essential each time
  Essential    10   Console, throughput, DNS, DHCP, Wi-Fi and local tools.
  Enterprise   19   Essential plus Tera Term, WinSCP, Tftpd64, CurrPorts,
                    Wireshark, Npcap, SNMP and two serial driver packages.
  Recovery      6   PuTTY, USB and adapter info, two serial drivers and
                    SystemRescue. Includes a large ISO.
  Complete     26   All entries, including both SystemRescue and Kali Live,
                    full Sysinternals and separate PsPing and TCPView.
  Installed         Only catalog folders present on this computer.
Profiles are additive. Switching profiles does not remove anything.
Use exFAT or NTFS for large images. Allow room for staging and backups.
Ventoy search settings determine which ISOs appear. Check for duplicates
in Backups and move archived ISO folders off the USB if necessary.

COMMAND PROMPT  /  Run from inside the master folder
  Get-NetKit.cmd -List
  Get-NetKit.cmd -Profile Enterprise
  Get-NetKit.cmd -Profile Enterprise -Verify
  Get-NetKit.cmd -Only PuTTY -Force
  Get-NetKit.cmd -Profile Installed -Check
  Get-NetKit.cmd -Profile Installed -Update
  Get-NetKit.cmd -Inventory
  Get-NetKit.cmd -Cleanup
  Get-NetKit.cmd -Cleanup -Apply
  Get-NetKit.cmd -SyncTo E:\ -Preview
  Get-NetKit.cmd -SyncTo E:\
  Get-NetKit.cmd -SyncTo E:\ -Watch
  Get-NetKit.cmd -ExportDrivers

From PowerShell use .\Get-NetKit.cmd or call the PS1 directly, e.g.
  .\Get-NetKit.ps1 -Only PuTTY,iperf3,WinSCP
-Only overrides profile selection. -IncludeIsos adds both images.
-Root selects an existing master folder. Leave it unset for normal use.
Exit 0 indicates completion, 1 a startup/action error, 2 package failures.
Check results for Unknown or Needs repair even if the check completed.

DOWNLOAD AND UPDATE BEHAVIOR
Default build skips intact files. -Check compares source URLs and available
digests or server timestamps. It may fetch checksums and web pages.
-Update repairs missing files and downloads detected changes. This is
best effort. A changed URL can indicate a repack, and an unchanged URL
can hide an update. Unknown means insufficient metadata. Use -Only NAME
-Force for a manual refresh. Vendor pages, redirects and rate limits can
cause failures. The downloader never runs the software it downloads.
LastRun.csv describes the latest build/check selection. -Verify reads
recorded hashes offline and writes no report. -Inventory rechecks all
existing catalog folders and rebuilds the guides, including absent tools.
Versions are estimates from URLs or executable metadata.

USB SYNC  /  One direction from master to the selected drive
Sync covers ALL present managed packages, the four launcher/guide files,
Apps and Extras. It skips master Reports, Backups and unrecorded files
inside managed packages. Review Apps and Extras for saved sessions,
private keys and confidential data before copying. Matching files in
Apps and Extras are overwritten when changed. Destination-only files
outside replaced packages are retained. No reverse sync or mirror purge.
The target is always a NetKit subfolder of the chosen parent directory.
Use the data partition, never EFI. No Ventoy configuration is edited.
Updates stage and verify managed packages individually, moving previous
copies including their settings into Backups. Changed packages can require
extra space. A failed run can leave some packages updated. After power
loss inspect Backups and .staging-* before retrying. Run one job at a time.
-Cleanup previews older recognized backups. -Cleanup -Apply deletes them,
retaining two previous folders per package. Review settings first.
Watch mode syncs immediately, then upon reinsertion of the matching
Windows volume serial while the console stays open. The drive letter may
change. Serial numbers are not proof of identity. Use only trusted media.
Stop with Ctrl+C between syncs. No scheduled task or service is installed.
Wait for completion and eject properly.

PREPARE FOR OFFLINE USE
* Wireshark is a PortableApps installer. Extract on Windows to
  Apps\WiresharkPortable before syncing. Test a saved capture. Live
  capture needs a compatible working driver such as Npcap. Npcap and
  Nmap are installers. Check Java for iReasoning and WLAN support in PE.
* D or -ExportDrivers uses an elevated Windows PowerShell session on a
  working representative PC. It exports third-party Net class packages
  into Extras\NIC-<timestamp> with an index. This may include VPNs or
  virtual adapters. Review and keep relevant hardware only. It does not
  install drivers, export Wi-Fi secrets or modify a boot image. Different
  hardware may require matching vendor INF, SYS and CAT files.
* CP210x and FTDI are USB serial drivers. Check the manual list for Cisco,
  Prolific and WCH. Put manual files and vendor notes under Extras.
* In WinPE, missing programs, .NET, PowerShell, runtimes and drivers can
  limit features. Field.cmd needs cmd.exe and uses choice.exe for its
  menu. With no choice.exe it displays the guide and opens a prompt.
  Reports reflect the running environment and contain sensitive data.

FIELD REFERENCE  /  Use systems and LANs you are authorized to test
  ipconfig /all              Check addressing, DNS and DHCP settings.
  ping -n 4 192.168.1.1      Substitute your gateway. ICMP can be blocked.
  nslookup host.example      Substitute a known local name.
  iperf3 -s                  On a second approved PC. Ctrl+C stops it.
  iperf3 -c 192.168.1.10     Replace with the peer's IP. Add -R to reverse.
  where pktmon               Check availability of Windows Packet Monitor.
Intermediate hop loss alone can mislead. Compare the endpoint too.
Match serial port, speed and flow control to the hardware manual.
Never enable a second DHCP server on a live network for troubleshooting.

TRUST AND MIGRATION
Review licenses and security alerts before use. Each NetKit.json records
file hashes and Windows signature results. ISO hashes and available GitHub
asset digests are checked. Other hashes are local baselines. Intact does
not mean trusted, signed or compatible. Keep a trusted master. Apps and
Extras are outside the package catalog. For v2 migration keep a backup,
copy the four top-level files over the old launchers and README, run
-Inventory and verify Installed. Move untracked software to Extras first.
