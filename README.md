F5 VPN Disconnect Analyzer
A PowerShell diagnostic tool designed to investigate F5 BIG-IP Edge Client VPN disconnects by correlating Windows networking events with F5 client logs.

Overview
VPN disconnections can originate from several sources, including local network interruptions, wireless connectivity problems, or VPN infrastructure issues.

This tool helps narrow down potential causes by examining relevant events within a specified timeframe.

Features
Correlates Windows networking events with F5 BIG-IP Edge Client logs.
Identifies and separates multiple disconnect incidents.
Helps distinguish local connectivity failures from VPN-side disconnects.
Filters potentially unrelated background events to reduce false positives.
Supports interactive and command-line execution.
Generates concise diagnostic summaries.
Provides optional verbose diagnostic output.
Accepts user-defined investigation dates and time ranges.
Requirements
Windows operating system
PowerShell
F5 BIG-IP Edge Client logs
Access to relevant Windows event logs
Usage
Run the script in PowerShell:

.\F5-VPN_Disconnect_Analyzer.ps1
The interactive mode prompts for an investigation date and start/end times.

Alternatively, specify parameters:

.\F5-VPN_Disconnect_Analyzer.ps1 -Date 112026 -Start 0925 -End 1045
For additional diagnostic information:

.\F5-VPN_Disconnect_Analyzer.ps1 -Date 112026 -Start 0925 -End 1045 -VerboseOutput
Display built-in help:

.\F5-VPN_Disconnect_Analyzer.ps1 -Help
How It Works
The analyzer examines Windows networking events and F5 client logs within the requested investigation window.

It correlates relevant events to identify possible relationships between local network interruptions and VPN disconnections.

When multiple incidents occur, the analyzer attempts to distinguish them rather than treating all events as a single disconnect.

Limitations
Results depend on the availability and completeness of Windows and F5 logs.
Event correlation does not guarantee identification of the root cause.
Some disconnect scenarios may not produce sufficient diagnostic evidence.
Results should be interpreted alongside other troubleshooting information.
Project Status
Initial working version.

The analyzer has been tested against known network-loss and VPN-disconnect scenarios, including investigations involving multiple incidents and potentially unrelated background events.

Additional improvements and diagnostic signatures may be added as new scenarios are identified.
