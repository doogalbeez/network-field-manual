# Network Field Manual

[Open the manual](https://doogalbeez.github.io/network-field-manual/) · [Download both folders](https://github.com/doogalbeez/network-field-manual/archive/refs/heads/main.zip) · [NetKit alone](https://github.com/doogalbeez/network-field-manual/raw/refs/heads/main/downloads/NetKit.zip)

## Two independent components

| Component | Start here | Use |
|---|---|---|
| [Manual](Manual/) | Open Manual/index.html in any modern browser | Learn, ask a question, follow guided triage or use the calculator. No installation required. |
| [NetKit](NetKit/) | Run NetKit/Get-NetKit.cmd on Windows | Build and maintain portable network tools, import a local download or sync to a USB data partition. |

The root page forwards existing bookmarks to the manual. For offline phone use, install the site from Safari, open it once online and check for the offline indicator. Test in airplane mode. The GitHub archive needs internet. Windows utilities download separately.

## Try a question

Open **Triage**. Type “Why did my switch port shut off?” and choose **Troubleshoot offline**. Common symptoms have checklists, commands and related lessons. Other questions use local article search. This does not inspect devices, confirm a diagnosis or run commands.

**Settings** can add a new-tab Google search or a separately billed OpenAI API request. Each requires its own button press. Only submit sanitized questions. Google searches can appear in history. The manual never includes your inventory or diagnostic files in the question. Online switches reset on reload.

For API help, use a trusted PC with Python 3.10 or later. Run **Manual/Start-Assistant.cmd** on Windows or run **python3 -I Manual/assistant.py**. The local helper reads OPENAI_API_KEY from the process environment or prompts in the terminal without echo. It listens on loopback and opens a new local tab. Enable API help in that tab under Settings. Close the terminal to stop. The default API model is gpt-5-mini. Set OPENAI_MODEL in the process environment to change it. The helper requests store=false. Provider data policies still apply. Never add keys to this repository, browser storage or a USB. GitHub Pages and ordinary file tabs do not handle keys. See [OpenAI key safety](https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety).

## Combine for field use

1. Extract both folders together. Keep the folder names. To upgrade an older master, keep its files in NetKit, replace the four launcher/guide files and place Manual beside it. Review the scripts before use.
2. In Get-NetKit.cmd choose **1**, then **2** for Enterprise and **2** to build. Check Docs/LastRun.csv and signature warnings. **5** verifies the profile. **M** imports supported portable apps including MobaXterm. **S** imports Sysinternals. See [NetKit instructions](NetKit/README.txt).
3. **6** generates Docs/Inventory.json, text, CSV, HTML and a linked **NetKit/index.html** with an embedded inventory snapshot. If you only downloaded the HTML manual, put it in NetKit as index.html first. You can also select Inventory.json in any manual's NetKit tab for that session.
4. **8** previews and syncs to the USB data partition. Use **Field.cmd → L** or open **NetKit/index.html** on the USB. The NetKit tab shows the exported tool state and relative folders. Browser restrictions may limit opening folders. Use Field.cmd to browse them. WinPE without a browser can use Docs/Field-Guide.txt. Run 6 and 8 again after updates.
5. Keep linked HTML private. Review Apps and Extras for saved sessions, logs and keys. Only distribute software in accordance with vendor licenses. Verify driver and capture support on the intended hardware.

## Publishing

Publish the repository root. Keep the manual self-contained. After editing NetKit, refresh downloads/NetKit.zip with only the four tracked NetKit files. Bump VERSION in sw.js for site changes. Keep field copies outside the published checkout. The local helper and Google are optional. No API key is required for the published site.

Use **Triage → Source review and corrections** for the December 18, 2026 review scope and source links. Test configuration changes on representative lab hardware first.
