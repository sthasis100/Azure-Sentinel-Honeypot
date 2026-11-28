# Cyber Home Lab + SOC: Azure Honeypot & Live Attack Map

A cloud SOC built from scratch on a free Azure subscription: a Windows VM deliberately exposed to the internet as a honeypot, its security logs forwarded to **Microsoft Sentinel**, failed logins enriched with GeoIP data, and a **live attack map** of where the attackers are coming from.

![Azure](https://img.shields.io/badge/Microsoft-Azure-0078D4?logo=microsoftazure&logoColor=white)
![Sentinel](https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-0a7bbb)
![KQL](https://img.shields.io/badge/Query-KQL-5C2D91)
![Log Analytics](https://img.shields.io/badge/Log%20Analytics-AMA%20%2B%20DCR-2e7d32)

![Live attack map in Microsoft Sentinel](docs/images/live-attack-map.png)

## Results

The attacks are real, not simulated. Automated scanners and bots found the VM quickly: **more than 6,000 failed logon attempts (Event ID 4625) in the first hour, and about 400 within a single minute**, from IP addresses across North America, Europe and Asia.

## Architecture

```mermaid
flowchart LR
    ATK(["Attackers on the<br/>public internet"]) -->|RDP / brute force| NSG
    subgraph AZ["Azure subscription · rg-soc-lab"]
        NSG["NSG<br/>allow any inbound"] --> VM["Windows 10 VM<br/>(honeypot, firewall off)"]
        VM -->|"Azure Monitor Agent<br/>+ Data Collection Rule"| LAW[("Log Analytics<br/>workspace")]
        GEO[["GeoIP watchlist<br/>~55,000 IP ranges"]] --> SEN
        LAW --> SEN["Microsoft Sentinel<br/>KQL · workbook"]
    end
    SEN --> MAP["Live attack map"]
```

## How it was built

1. **Azure foundation:** resource group, virtual network, and a Windows 10 VM with an official-sounding name so it looks like a real corporate host.
2. **Make it a target:** replaced the default NSG rule with an **allow-any inbound** rule and turned off Windows Defender Firewall inside the VM (lab only, never in production).
3. **Understand the logs locally:** generated failed logins and filtered the Security log for **Event ID 4625** in Event Viewer.
4. **Centralize the logs:** created a Log Analytics workspace, attached **Microsoft Sentinel**, installed the Windows Security Events connector, and built a **Data Collection Rule** that deployed the Azure Monitor Agent to the VM.
5. **Query with KQL:** confirmed ingestion with `SecurityEvent` and filtered to failed logons.
6. **Enrich with location:** uploaded a ~55,000-row **GeoIP watchlist** and joined it to attacker IPs.
7. **Visualize:** built a Sentinel **workbook** that plots failed logins by location, sized by attempt volume.
8. **Clean up:** deleted the resource group to stop all charges.

```kql
// Failed logons, most recent first
SecurityEvent
| where EventID == 4625
| project TimeGenerated, Account, Computer, IpAddress, Activity
| order by TimeGenerated desc
```

<table>
<tr>
<td><img src="docs/images/nsg-allow-any-inbound.png" alt="NSG rule allowing any inbound traffic"><br><sub>Opening the NSG to all inbound traffic</sub></td>
<td><img src="docs/images/event-4625-failed-logons.png" alt="Event Viewer showing Event ID 4625"><br><sub>Event ID 4625 (failed logon) in the Security log</sub></td>
</tr>
<tr>
<td colspan="2"><img src="docs/images/geoip-watchlist.png" alt="GeoIP watchlist queried in Log Analytics"><br><sub>The GeoIP watchlist as a queryable table: IP ranges mapped to city, country and coordinates</sub></td>
</tr>
</table>

## Key takeaways

- **Exposure gets noticed in minutes.** Credential-stuffing and scanning run 24/7, which is why monitoring matters on anything internet-facing.
- **Logs only help if they leave the box.** An agent plus a DCR moves them to a central workspace that survives the VM.
- **Enrichment turns data into intelligence.** A raw IP means little; IP + location + volume tells a story.
- **GeoIP is approximate.** VPNs and proxies mean the map shows a general picture, not precise attacker locations.

## Skills demonstrated

Azure (resource groups, VNets, VMs, NSGs) · Microsoft Sentinel · Log Analytics · Azure Monitor Agent & Data Collection Rules · Windows security event logging (4625) · KQL · watchlists & log enrichment · Sentinel workbooks

## Next steps

Analytic rules that open incidents automatically, incident triage workflows, deeper KQL threat hunting, and more data sources such as Entra ID sign-in logs. The [Azure Sentinel + FortiGate lab](https://github.com/sthasis100/Azure-Sentinel) takes the first of these further.

## Full report

The complete guide with all 48 screenshots is in [`CyberHomeLab_Final.docx`](CyberHomeLab_Final.docx).

## Credits

Built by following Josh Madakor's well-known Azure SOC honeypot lab, including its GeoIP watchlist and attack-map workbook.

---

**Author:** [Aashish Shrestha](https://github.com/sthasis100) · M.S. Cybersecurity & Digital Forensics, University at Albany (SUNY)
