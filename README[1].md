# FortiGate Policy Studio 2.0

FortiGate Policy Studio turns FortiGate traffic-log exports into a compact,
reviewable policy proposal. It combines a desktop GUI with the existing CLI
workflow and keeps analysis, human approval, export, and read-only auditing in
one place.

## Highlights

- Reads CSV, TSV, TXT, XLSX, and XLSM reports.
- Detects report preambles, delimiters, and common FortiGate column aliases.
- Normalizes IPv4-mapped IPv6 addresses.
- Compares seven aggregation strategies side by side.
- Separates lossless-for-observed-traffic results from over-permitting options.
- Shows observed flows, selected policies, reduction, and capture confidence.
- Requires explicit policy approval; nothing is pre-approved.
- Exports an Excel review workbook and optional FortiGate CLI configuration.
- Generates an approved, staged change package with pre-check, validation, and
  rollback commands for the normal production change process.
- Includes a read-only live firewall audit for duplicate, shadowed, broad, dead,
  and unused configuration findings.
- Rejects every API method except GET; the application cannot deploy changes
  through the FortiGate API.
- Keeps the optional read-only audit token in memory only; it is not written to
  disk or logs.

## Requirements

- Python 3.10 or newer
- `openpyxl`
- Tkinter (included with standard Python installations on Windows)

Install the dependency:

```powershell
py -3 -m pip install -r requirements.txt
```

## Run the GUI

On Windows, double-click `Run_FortiGate_Policy_Studio.bat`, or run:

```powershell
py -3 FortiGate_Policy_Studio.py
```

The recommended workflow is:

1. Open a traffic-log report.
2. Analyse and compare aggregation levels. Level 6 is the GUI default because
   it preserves the observed flow set while compressing contiguous IPs.
3. Review the capture-confidence message and every proposed policy.
4. Explicitly approve only the policies that have been checked.
5. Export the workbook, CLI, and approved change package for peer review.
6. Take a configuration backup and apply the reviewed files through the normal
   production change-control method, then run the included validation commands.

To explore the interface without using production data, open the included
`sample_traffic.csv` file and click **Analyse**.

## Expected input

Export a traffic report from FortiAnalyzer for the broad policy you want to
tighten—for example, a policy whose source, destination, and/or service is set
to `ALL`—and load that report into the application. The tool uses the traffic
that actually matched that policy to generate its reviewable proposal.

At minimum, the report must contain `srcip` and `dstip`. The most useful input
also includes:

```text
srcintf, dstintf, srcip, dstip, dstport, Service, hit_count, timestamp
```

Common alternative column names are recognized automatically.

## CLI example

```powershell
py -3 FortiGate_Policy_Studio.py report.csv --level 6 --out review.xlsx --cli
```

Run with `--help` for the complete CLI reference.

## Safety notes

"Lossless" means lossless for the traffic observed in the supplied capture. It
does not prove that the capture represents every legitimate future flow.
Validate the capture window, business requirements, routing, NAT, identity,
inspection profiles, schedule, and change plan before implementation.

The application does not write configuration through the FortiGate API. Its
optional live audit is technically limited to read-only GET requests. The tool
also does not change the FortiGate intrazone setting.

FortiGate and Fortinet are trademarks of Fortinet, Inc. This independent
utility is not affiliated with or endorsed by Fortinet.
