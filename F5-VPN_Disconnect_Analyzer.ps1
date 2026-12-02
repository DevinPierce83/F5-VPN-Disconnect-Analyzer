# F5 BIG-IP VPN Disconnect Analyzer
# Correlates known Windows/F5 events and also surfaces unclassified suspicious events.

[CmdletBinding()]
param(
    [string]$Date,
    [string]$Start,
    [string]$End,
    [switch]$VerboseOutput,
    [switch]$Help
)
$interactiveLaunch = (
    -not $PSBoundParameters.ContainsKey('Date') -and
    -not $PSBoundParameters.ContainsKey('Start') -and
    -not $PSBoundParameters.ContainsKey('End') -and
    -not $PSBoundParameters.ContainsKey('Help')
)
if ($Help) {
@"
Analyzes F5 BIG-IP Edge Client VPN disconnects using Windows and F5 client logs.

USAGE

  F5-VPN_Disconnect_Analyzer.ps1 [-Date MMDDYY] [-Start HMM|HHMM] [-End HMM|HHMM] [-VerboseOutput] [-Help]

PARAMETERS

  -Date MMDDYY        Date to analyze.
                      Format: MMDDYY
                      Example: 112026 = November 20, 2026

  -Start HMM|HHMM     Beginning of the troubleshooting window.
                      Uses 24-hour time.
                      Examples:
                        925  = 09:25
                        1345 = 13:45 (1:45 PM)

  -End HMM|HHMM       End of the troubleshooting window.
                      Uses 24-hour time.
                      Examples:
                        942  = 09:42
                        1530 = 15:30 (3:30 PM)

  -VerboseOutput      Creates an additional unfiltered diagnostic report
                      containing all collected Windows and F5 events.

                      Use when the normal report does not adequately explain
                      the VPN disconnect.

  -Help               Displays this help information and exits.

OUTPUT

  Normal:
    BigIPOutput_MMDDYY_HHMM-HHMM.txt

  With -VerboseOutput:
    BigIPVerbose_MMDDYY_HHMM-HHMM.txt

EXAMPLES

  F5-VPN_Disconnect_Analyzer.ps1 -Date 112026 -Start 925 -End 1530

  F5-VPN_Disconnect_Analyzer.ps1 -Date 112026 -Start 925 -End 1530 -VerboseOutput

  F5-VPN_Disconnect_Analyzer.ps1

    Runs interactively and prompts for Date, Start, and End.
"@ | Write-Host

    exit 0
}
if ($Date)  { $dateInput = $Date }
if ($Start) { $startInput = $Start }
if ($End)   { $endInput = $End }

Write-Host "`n=== F5 VPN Disconnect Analyzer ===" -ForegroundColor Cyan

if (-not $dateInput)  { $dateInput  = Read-Host "Date (MMDDYY)" }
if (-not $startInput) { $startInput = Read-Host "Start time (HMM or HHMM)" }
if (-not $endInput)   { $endInput   = Read-Host "End time (HMM or HHMM)" }

# Allow HMM as shorthand for 0HMM.
if ($startInput.Length -eq 3) { $startInput = "0$startInput" }
if ($endInput.Length -eq 3)   { $endInput   = "0$endInput" }

try {
    $startTime = [datetime]::ParseExact(
        "$dateInput $startInput",
        "MMddyy HHmm",
        [Globalization.CultureInfo]::InvariantCulture
    )

    $endTime = [datetime]::ParseExact(
        "$dateInput $endInput",
        "MMddyy HHmm",
        [Globalization.CultureInfo]::InvariantCulture
    )

    if ($endTime -le $startTime) {
        throw "The ending time must be later than the starting time."
    }
}
catch {
    Write-Host "Invalid time range: $($_.Exception.Message)" -ForegroundColor Red
	Write-Host "Expected format: Date MMDDYY, times HMM or HHMM. Example: 112026, 925, 1045." -ForegroundColor Yellow
    exit 1
}

$outputFileName = "BigIPOutput_{0}_{1}-{2}.txt" -f `
    $startTime.ToString('MMddyy'),
    $startTime.ToString('HHmm'),
    $endTime.ToString('HHmm')

$outputPath = Join-Path -Path $PSScriptRoot -ChildPath $outputFileName

$verboseOutputPath = Join-Path -Path $PSScriptRoot -ChildPath (
    "BigIPVerbose_{0}_{1}-{2}.txt" -f
    $startTime.ToString('MMddyy'),
    $startTime.ToString('HHmm'),
    $endTime.ToString('HHmm')
)

Write-Host "Investigation window: $($startTime.ToString('MM/dd/yyyy HH:mm')) - $($endTime.ToString('HH:mm'))" -ForegroundColor DarkGray

Write-Host "Report will be saved to: $outputPath" -ForegroundColor DarkGray
@"
F5 BIG-IP VPN Disconnect Analyzer
Investigation window: $($startTime.ToString('MM/dd/yyyy HH:mm')) - $($endTime.ToString('HH:mm'))
Generated: $(Get-Date -Format 'MM/dd/yyyy HH:mm:ss')
"@ | Set-Content -LiteralPath $outputPath

$providerRules = @(
    @{ Pattern='Netwtw*'; Category='Wi-Fi' },
    @{ Pattern='Microsoft-Windows-WLAN-AutoConfig'; Category='Wi-Fi' },
    @{ Pattern='Microsoft-Windows-NDIS*'; Category='Network Adapter' },
    @{ Pattern='e1*'; Category='Ethernet' },
    @{ Pattern='Microsoft-Windows-Dhcp-Client'; Category='DHCP' },
    @{ Pattern='Microsoft-Windows-DNS-Client'; Category='DNS' },
    @{ Pattern='Microsoft-Windows-TCPIP'; Category='TCP/IP' },
    @{ Pattern='Tcpip'; Category='TCP/IP' },
    @{ Pattern='Microsoft-Windows-NetworkProfile'; Category='Network Profile' },
    @{ Pattern='Microsoft-Windows-NlaSvc'; Category='Network Detection' },
    @{ Pattern='Microsoft-Windows-Schannel'; Category='TLS' },
    @{ Pattern='Schannel'; Category='TLS' },
    @{ Pattern='Microsoft-Windows-CAPI2'; Category='Certificate' },
    @{ Pattern='Microsoft-Windows-CertificateServicesClient*'; Category='Certificate' },
    @{ Pattern='Service Control Manager'; Category='Service' },
    @{ Pattern='Application Error'; Category='Application Crash' },
    @{ Pattern='Application Hang'; Category='Application Hang' },
    @{ Pattern='Windows Error Reporting'; Category='Application Crash' },
    @{ Pattern='Microsoft-Windows-WER-SystemErrorReporting'; Category='System Crash' },
    @{ Pattern='Microsoft-Windows-Kernel-Power'; Category='Power' },
    @{ Pattern='Microsoft-Windows-Power-Troubleshooter'; Category='Power' },
    @{ Pattern='Microsoft-Windows-UserPnp'; Category='Device' },
    @{ Pattern='*F5*'; Category='F5' }
)

$eventTranslations = @{
    'Netwtw16:8000' = @{ Severity='Critical'; Summary='Intel Wi-Fi adapter or driver halted.' }
    'Netwtw16:6062' = @{ Severity='Warning'; Summary='Intel Wi-Fi driver reported an internal warning or reset condition.' }
    'Netwtw16:7029' = @{ Severity='Recovery'; Summary='Intel Wi-Fi driver initialized.' }
    'Netwtw16:7010' = @{ Severity='Recovery'; Summary='Intel Wi-Fi driver was enabled.' }
    'Microsoft-Windows-WLAN-AutoConfig:10002' = @{ Severity='Critical'; Summary='Windows WLAN extensibility module stopped.' }
    'Microsoft-Windows-WLAN-AutoConfig:10001' = @{ Severity='Recovery'; Summary='Windows WLAN extensibility module started.' }
    'Microsoft-Windows-DNS-Client:8003' = @{ Severity='Warning'; Summary='DNS registration timed out, possibly while connectivity was unavailable or recovering.' }
    'Microsoft-Windows-DNS-Client:8008' = @{ Severity='Warning'; Summary='DNS registration failed because of a local or system networking problem.' }
    'Microsoft-Windows-TCPIP:4199' = @{ Severity='Critical'; Summary='Windows detected an IP address conflict.' }
    'Tcpip:4199' = @{ Severity='Critical'; Summary='Windows detected an IP address conflict.' }
    'Microsoft-Windows-NetworkProfile:10000' = @{ Severity='Recovery'; Summary='Windows connected to a network.' }
    'Microsoft-Windows-NetworkProfile:10001' = @{ Severity='Critical'; Summary='Windows disconnected from a network.' }
    'Microsoft-Windows-Power-Troubleshooter:1' = @{ Severity='Recovery'; Summary='The computer resumed from sleep.' }
    'Microsoft-Windows-Kernel-Power:42' = @{ Severity='Critical'; Summary='The computer entered sleep, interrupting active network connections.' }
}

$f5Patterns = @(
    @{ Pattern='connection was closed by server|End of Session'; Category='Server Disconnect'; Severity='Information'; Summary='The F5 session was intentionally ended by the BIG-IP/server side.' },
    @{ Pattern='\b10054\b|forcibly closed by the remote host'; Category='Connection Reset'; Severity='Critical'; Summary='The F5 tunnel connection was reset.' },
    @{ Pattern='Tunnel RECONNECT.*ENDS \(FAILED.*11001|No such host is known'; Category='DNS Failure'; Severity='Critical'; Summary='F5 could not resolve the VPN server during reconnect.' },
    @{ Pattern='name resolution failed'; Category='DNS Failure'; Severity='Warning'; Summary='F5 reported a name-resolution failure.' },
    @{ Pattern='Failed to open socket channel|Failed to connect.*connection attempt failed'; Category='Connectivity'; Severity='Critical'; Summary='F5 could not establish a network connection to the VPN server.' },
    @{ Pattern='Tunnel RECONNECT.*ENDS \(FAILED'; Category='Reconnect Failure'; Severity='Critical'; Summary='The F5 tunnel reconnect attempt failed.' },
    @{ Pattern='Tunnel RECONNECT.*BEGINS'; Category='Reconnect Attempt'; Severity='Information'; Summary='F5 started a tunnel reconnect attempt.' },
    @{ Pattern='Tunnel RECONNECT.*ENDS \(SUCCESS\)'; Category='Recovery'; Severity='Recovery'; Summary='The F5 VPN tunnel reconnected successfully.' },
    @{ Pattern='control channel established'; Category='Recovery'; Severity='Recovery'; Summary='F5 re-established its control channel.' },
    @{ Pattern='ISESSION_STATE_CONNECTED, ISESSION_STATE_TUNNEL_OPEN'; Category='Recovery'; Severity='Recovery'; Summary='The F5 VPN tunnel opened successfully.' },
    @{ Pattern='SSL_connect\(\) failed|SSL_ERROR_(?!NONE)|handshake failed'; Category='TLS/DTLS'; Severity='Critical'; Summary='F5 encountered an SSL, TLS, or DTLS connection failure.' },
    @{ Pattern='tunnel was not writeable several times in a row'; Category='Tunnel'; Severity='Warning'; Summary='The F5 tunnel repeatedly failed to transmit traffic.' },
    @{ Pattern='ErrUserInitiated|user_initiated'; Category='User Disconnect'; Severity='Information'; Summary='The VPN session appears to have been disconnected by the user.' },
	@{ Pattern='ALWAYS_DISCONNECTED'; Category='Client State'; Severity='Information'; Summary='F5 reported a disconnected client state; this does not by itself establish who initiated the disconnect.' },
    @{ Pattern='out_of_compliance|POLICY_SERVER Policy check failed|ErrFileCheck|ErrProcessCheck|ErrOesisCheck|ErrMachineCertCheck|ErrMachineInfoCheck|ErrRegistryCheck'; Category='Posture Check'; Severity='Critical'; Summary='An F5 endpoint posture or compliance check failed.' },
    @{ Pattern='inactivity timeout|idle timeout|session timeout'; Category='Session Timeout'; Severity='Warning'; Summary='The F5 VPN session ended because of a timeout.' }
)

# Broad catch-all for F5 failures that do not match a known signature.
$genericF5FailurePattern = '(?i)\b(error|failed|failure|exception|crash|fatal|timeout|timed out|closed|disconnect|terminated|unavailable|not writeable|cannot|unable)\b'

function Get-ProviderCategory([string]$ProviderName) {
    foreach ($rule in $providerRules) {
        if ($ProviderName -like $rule.Pattern) { return $rule.Category }
    }
    return $null
}

function Get-WindowsSummary($Event) {
    $key = "$($Event.ProviderName):$($Event.Id)"
    if ($eventTranslations[$key]) {
        return [pscustomobject]@{ Severity=$eventTranslations[$key].Severity; Summary=$eventTranslations[$key].Summary; Known=$true }
    }
    $sev = if ($Event.LevelDisplayName -in @('Critical','Error')) { 'Critical' } elseif ($Event.LevelDisplayName -eq 'Warning') { 'Warning' } else { 'Information' }
    $msg = if ([string]::IsNullOrWhiteSpace($Event.Message)) { 'No event description was provided.' } else { ($Event.Message -replace "`r|`n",' ' -replace '\s+',' ').Trim() }
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0,297) + '...' }
    [pscustomobject]@{ Severity=$sev; Summary=$msg; Known=$false }
}

Write-Host "`nCollecting Windows events..." -ForegroundColor Yellow

$windowsLogNames = @(
    'System',
    'Application',
    'Microsoft-Windows-NetworkProfile/Operational',
    'Microsoft-Windows-WLAN-AutoConfig/Operational'
)

$allWin = @()

foreach ($logName in $windowsLogNames) {
    $events = @(
        Get-WinEvent -FilterHashtable @{
            LogName   = $logName
            StartTime = $startTime
            EndTime   = $endTime
        } -ErrorAction SilentlyContinue
    )

    if ($events.Count -gt 0) {
        $allWin += $events
    }
}

$allWin = $allWin | Sort-Object TimeCreated
$knownWindows = @()
$otherWindows = @()
$verboseWindows = @()

foreach ($ev in $allWin) {
    $category = Get-ProviderCategory $ev.ProviderName
    $details = Get-WindowsSummary $ev
	if ($VerboseOutput) {
    $verboseWindows += [pscustomobject]@{
        Time        = $ev.TimeCreated
        Source      = 'Windows'
        Category    = $(if ($category) { $category } else { 'Unclassified Windows' })
        Severity    = $details.Severity
        Provider    = $ev.ProviderName
        EventID     = $ev.Id
        Description = $details.Summary
        RawLine     = $ev.Message
        Known       = $details.Known
    }
}
    $isProblem = $ev.LevelDisplayName -in @('Critical','Error','Warning')
    $isKnown = [bool]($category -and ($details.Known -or $isProblem))

    $obj = [pscustomobject]@{
        Time        = $ev.TimeCreated
        Source      = 'Windows'
        Category    = if ($category) { $category } else { 'Unclassified Windows' }
        Severity    = $details.Severity
        Provider    = $ev.ProviderName
        EventID     = $ev.Id
        Description = $details.Summary
        RawLine     = $null
        Known       = $isKnown
    }

    if ($isKnown) {
        $knownWindows += $obj
    }
    elseif ($isProblem) {
        $otherWindows += $obj
    }
}

$f5LogNames = @(
    'logterminal.txt',
    'f5DialServer.txt',
    'f5TunnelServer.txt',
    'f5TunnelServerX.txt',
    'f5NAHost.txt',
    'f5dskctl.txt',
    'f5dsklog.txt',
    'f5MachineTunnelInfo.log',
    'F5TrafficSrv.txt',
    'F5InspectorService.log'
)

# Resolve and de-duplicate search folders before recursively scanning them.
# Several of the Temp environment paths commonly point to the same directory.
$f5SearchFolders = @(
    $env:TEMP,
    "$env:LOCALAPPDATA\Temp",
    "$env:LOCALAPPDATA\F5 Networks",
    "$env:USERPROFILE\AppData\Local\Temp",
    "$env:WINDIR\Temp"
) |
    Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
    ForEach-Object {
        try {
            (Resolve-Path -LiteralPath $_ -ErrorAction Stop).Path.TrimEnd('\')
        }
        catch {
            $_
        }
    } |
    Sort-Object -Unique

Write-Host 'Searching for F5 client logs...' -ForegroundColor Yellow

# Scan each unique folder once rather than once per F5 filename.
$f5Files = @(
    foreach ($folder in $f5SearchFolders) {
        Get-ChildItem -LiteralPath $folder -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in $f5LogNames }
    }
) |
    Sort-Object FullName -Unique |
    Where-Object {
        $_.LastWriteTime -ge $startTime.AddDays(-1) -and
        $_.LastWriteTime -le $endTime.AddDays(1)
    }

$knownF5 = @()
$otherF5 = @()
$verboseF5 = @()
foreach ($file in $f5Files) {
    foreach ($line in Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue) {
        if ($line -notmatch '^(?<timestamp>\d{4}-\d{2}-\d{2},\d{2}:\d{2}:\d{2}:\d{3})') { continue }
        try {
            $utc = [datetime]::ParseExact($Matches.timestamp,'yyyy-MM-dd,HH:mm:ss:fff',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
            $eventTime = $utc.ToLocalTime()
        } catch { continue }
        if ($eventTime -lt $startTime -or $eventTime -gt $endTime) { continue }
		if ($VerboseOutput) {
    $verboseF5 += [pscustomobject]@{
        Time        = $eventTime
        Source      = 'F5 Log'
        Category    = 'Raw F5'
        Severity    = 'Information'
        Provider    = $file.Name
        EventID     = '-'
        Description = 'Raw F5 client log event.'
        RawLine     = $line.Trim()
        Known       = $false
    }
}

        $matched = $null
        foreach ($rule in $f5Patterns) { if ($line -match $rule.Pattern) { $matched=$rule; break } }
        if ($matched) {
            $knownF5 += [pscustomobject]@{ Time=$eventTime; Source='F5 Log'; Category=$matched.Category; Severity=$matched.Severity; Provider=$file.Name; EventID='-'; Description=$matched.Summary; RawLine=$line.Trim(); Known=$true }
        }
        elseif ($line -match $genericF5FailurePattern) {
            $otherF5 += [pscustomobject]@{ Time=$eventTime; Source='F5 Log'; Category='Unclassified F5'; Severity='Warning'; Provider=$file.Name; EventID='-'; Description='Unclassified F5 diagnostic event that may be relevant.'; RawLine=$line.Trim(); Known=$false }
        }
    }
}

# De-duplicate events occurring in the same second with the same classification.
$knownF5 = $knownF5 | Sort-Object Time | Group-Object { '{0}|{1}|{2}' -f $_.Time.ToString('yyyy-MM-dd HH:mm:ss'),$_.Category,$_.Description } | ForEach-Object { $_.Group | Select-Object -First 1 }
$otherF5 = $otherF5 | Sort-Object Time | Group-Object { '{0}|{1}|{2}' -f $_.Time.ToString('yyyy-MM-dd HH:mm:ss'),$_.Provider,$_.RawLine } | ForEach-Object { $_.Group | Select-Object -First 1 }
$knownWindows = $knownWindows | Where-Object { $_.Severity -ne 'Information' -or $_.EventID -in @(7029,7010,10000,10001) }

$results = @($knownWindows) + @($knownF5) | Sort-Object Time
$normalReportOtherResults = @($otherWindows) + @($otherF5) | Sort-Object Time
# Identify incidents from meaningful outage anchors rather than routine
# tunnel warnings or unrelated Windows events.
$incidentContextBefore = [TimeSpan]::FromSeconds(30)
$incidentContextAfter  = [TimeSpan]::FromSeconds(120)
$incidentMergeGap      = [TimeSpan]::FromMinutes(3)

$allRelevantEvents = @($results) + @($normalReportOtherResults) | Sort-Object Time

$incidentAnchors = $results | Where-Object {
    $_.Category -in @(
        'Server Disconnect',
        'User Disconnect',
        'Connection Reset',
        'Session Timeout',
        'Posture Check'
    ) -or
    (
        $_.Category -in @('Application Crash','Application Hang') -and
        (
            $_.Description -match '(?i)\bF5\b|BIG-IP|Edge Client|f5[a-zA-Z0-9]*' -or
            $_.Provider -match '(?i)\bF5\b|BIG-IP|Edge Client|f5[a-zA-Z0-9]*'
        )
    ) -or
    (
        $_.Category -in @(
            'Wi-Fi',
            'Ethernet',
            'Network Adapter',
            'DHCP',
            'TCP/IP',
            'Network Profile',
            'Network Detection',
            'Power'
        ) -and
        $_.Severity -eq 'Critical'
    ) -or
    (
        $_.Category -in @(
            'Connectivity',
            'Reconnect Failure',
            'DNS Failure',
            'TLS/DTLS',
            'TLS/Certificate'
        ) -and
        $_.Severity -eq 'Critical'
    )
} | Sort-Object Time

$incidentWindows = @()

foreach ($anchor in $incidentAnchors) {
    $windowStart = $anchor.Time - $incidentContextBefore
    $windowEnd   = $anchor.Time + $incidentContextAfter

    if (
        $incidentWindows.Count -gt 0 -and
        $windowStart -le ($incidentWindows[-1].End + $incidentMergeGap)
    ) {
        if ($windowEnd -gt $incidentWindows[-1].End) {
            $incidentWindows[-1].End = $windowEnd
        }
    }
    else {
        $incidentWindows += [pscustomobject]@{
            Start = $windowStart
            End   = $windowEnd
        }
    }
}

$incidents = @()

foreach ($window in $incidentWindows) {
    $incidentEvents = @(
        $allRelevantEvents | Where-Object {
            $_.Time -ge $window.Start -and
            $_.Time -le $window.End
        }
    )

    if ($incidentEvents.Count -gt 0) {
        $incidents += ,$incidentEvents
    }
}
function Show-Event($r) {
    $color = switch ($r.Severity) { 'Critical' {'Red'} 'Warning' {'Yellow'} 'Recovery' {'Green'} default {'White'} }
    Write-Host $r.Time.ToString('yyyy-MM-dd HH:mm:ss') -NoNewline -ForegroundColor DarkGray
    Write-Host " [$($r.Severity)] [$($r.Category)]" -ForegroundColor $color
    Write-Host "  $($r.Description)"
    Write-Host "  Source: $($r.Source) | $($r.Provider) | Event: $($r.EventID)"
    if ($r.RawLine) { $raw=$r.RawLine; if($raw.Length -gt 300){$raw=$raw.Substring(0,297)+'...'}; Write-Host "  Detail: $raw" -ForegroundColor DarkGray }
    Write-Host ''
}

if ($incidents.Count -gt 0) {
    "`r`n=== Incident Timelines ===`r`n" | Add-Content -LiteralPath $outputPath

    $timelineIncidentNumber = 0

    foreach ($incident in $incidents) {
        $timelineIncidentNumber++

        $incidentStart = ($incident | Sort-Object Time | Select-Object -First 1).Time
        $incidentEnd   = ($incident | Sort-Object Time | Select-Object -Last 1).Time

        "`r`n--- Incident $timelineIncidentNumber - $($incidentStart.ToString('HH:mm:ss')) to $($incidentEnd.ToString('HH:mm:ss')) ---`r`n" |
            Add-Content -LiteralPath $outputPath

        foreach ($event in ($incident | Sort-Object Time)) {
            $detail = if ($event.RawLine) {
                $raw = $event.RawLine

                if ($raw.Length -gt 300) {
                    $raw = $raw.Substring(0,297) + '...'
                }

                "`r`n  Detail: $raw"
            }
            else {
                ''
            }

@"
$($event.Time.ToString('yyyy-MM-dd HH:mm:ss')) [$($event.Severity)] [$($event.Category)]
  $($event.Description)
  Source: $($event.Source) | $($event.Provider) | Event: $($event.EventID)$detail

"@ | Add-Content -LiteralPath $outputPath
        }
    }
}

$assessmentOutput = @()

function Write-Assessment {
    param(
        [string]$Message,
        [ConsoleColor]$Color = [ConsoleColor]::White
    )

    Write-Host $Message -ForegroundColor $Color
    $script:assessmentOutput += $Message
}

Write-Host '=== Assessment ===' -ForegroundColor Cyan

$incidentNumber = 0
if ($incidents.Count -eq 0) {
    Write-Assessment 'No VPN disconnect incidents were detected in the requested time range.' -Color Green
}
foreach ($incident in $incidents) {
    $incidentNumber++

    $incidentResults = @($incident | Where-Object { $_.Known })
    $incidentOther   = @($incident | Where-Object { -not $_.Known })

    $incidentStart = ($incident | Sort-Object Time | Select-Object -First 1).Time
    $incidentEnd   = ($incident | Sort-Object Time | Select-Object -Last 1).Time

    Write-Assessment ""
    Write-Assessment "Incident $incidentNumber - $($incidentStart.ToString('HH:mm:ss')) to $($incidentEnd.ToString('HH:mm:ss'))" -Color Cyan

    $f5ServerDisconnect = $incidentResults | Where-Object Category -eq 'Server Disconnect'
    $f5Posture = $incidentResults | Where-Object Category -eq 'Posture Check'
    $f5Timeout = $incidentResults | Where-Object Category -eq 'Session Timeout'
    $f5Reset = $incidentResults | Where-Object Category -eq 'Connection Reset'
    $f5UserDisconnect = $incidentResults | Where-Object Category -eq 'User Disconnect'
    $f5Recovery = $incidentResults | Where-Object Category -eq 'Recovery'

    $clientFailure = $incidentResults | Where-Object {
        $_.Category -in @('Application Crash','Application Hang','Service') -and
        $_.Severity -in @('Critical','Warning') -and
        ($_.Description -match '(?i)\bF5\b|BIG-IP|Edge Client|f5[a-zA-Z0-9]*') -and
        (
            $_.Category -in @('Application Crash','Application Hang') -or
            $_.Description -match '(?i)\b(failed|failure|terminated|stopped|crash|unexpectedly|error)\b'
        )
    }

    $tlsCertFailure = $incidentResults | Where-Object {
        (
            $_.Category -in @('TLS/Certificate','TLS/DTLS') -and
            $_.Severity -in @('Critical','Warning')
        ) -or
        (
            $_.Category -in @('TLS','Certificate') -and
            (
                $_.Severity -eq 'Critical' -or
                ($_.Severity -eq 'Warning' -and $_.Known)
            )
        )
    }

    $f5Connectivity = $incidentResults | Where-Object {
        $_.Category -in @('Connectivity','Reconnect Failure','Tunnel') -and
        $_.Severity -in @('Critical','Warning')
    }

$physicalNetworkFailure = $incidentResults | Where-Object {
    $_.Category -in @(
        'Wi-Fi',
        'Ethernet',
        'Network Adapter',
        'Power'
    ) -and
    (
        $_.Severity -eq 'Critical' -or
        ($_.Severity -eq 'Warning' -and $_.Known)
    )
}

$logicalNetworkFailure = $incidentResults | Where-Object {
    $_.Category -in @(
        'DHCP',
        'TCP/IP',
        'Network Profile',
        'Network Detection'
    ) -and
    (
        $_.Severity -eq 'Critical' -or
        ($_.Severity -eq 'Warning' -and $_.Known)
    )
}

    $dnsFailure = $incidentResults | Where-Object {
        (
            $_.Category -eq 'DNS Failure' -and
            $_.Severity -in @('Critical','Warning')
        ) -or
        (
            $_.Category -eq 'DNS' -and
            (
                $_.Severity -eq 'Critical' -or
                ($_.Severity -eq 'Warning' -and $_.Known)
            )
        )
    }

    if ($f5Posture) {
        Write-Assessment 'Likely cause: F5 endpoint posture/compliance failure.' -Color Red
    }
    elseif ($f5Timeout) {
        Write-Assessment 'Likely cause: F5 session or inactivity timeout.' -Color Yellow
    }
	elseif ($physicalNetworkFailure) {
		Write-Assessment 'Likely cause: The underlying Windows network connection was interrupted.' -Color Red
		Write-Assessment 'The F5 disconnect was probably a consequence of the network interruption.'
	}
	elseif ($f5ServerDisconnect) {
		Write-Assessment 'Cause: The VPN session was terminated by the BIG-IP/server.' -Color Yellow
	
		if ($logicalNetworkFailure) {
			Write-Assessment 'Windows also recorded network-profile or logical-network changes during teardown; these may be consequences of the VPN session ending.'
		}
	}
	elseif ($logicalNetworkFailure) {
		Write-Assessment 'Likely cause: Windows detected a logical network connectivity failure.' -Color Red
		Write-Assessment 'No physical adapter failure was identified in the same incident.'
}	
    elseif ($dnsFailure) {
        Write-Assessment 'Likely cause: DNS/name resolution failure.' -Color Red
        Write-Assessment 'The network connection may still have been available, but the VPN endpoint could not be resolved.'
    }
    elseif ($tlsCertFailure) {
        Write-Assessment 'Likely cause: An SSL/TLS/DTLS or certificate-related failure occurred.' -Color Red
    }
    elseif ($clientFailure) {
        Write-Assessment 'Likely cause: An F5 client component or related Windows service failed.' -Color Red
    }
    elseif ($f5Reset) {
        Write-Assessment 'Likely cause: The F5 connection was reset.' -Color Red
        Write-Assessment 'The reset may have originated from the client, network path, firewall, or BIG-IP.'
    }
    elseif ($f5Connectivity) {
        Write-Assessment 'Likely cause: F5 could not maintain or re-establish connectivity to the VPN server.' -Color Red
    }
    elseif ($f5UserDisconnect) {
        Write-Assessment 'Cause: The VPN session appears to have been disconnected by the user.' -Color Yellow
    }
    elseif ($incidentOther.Count -gt 0) {
        Write-Assessment 'No recognized failure signature identified, but potentially relevant events were detected.' -Color Yellow
    }
    else {
        Write-Assessment 'No known failure signature or suspicious event was identified.' -Color Yellow
    }

if ($f5Recovery) {
    $lastRecovery = $f5Recovery |
        Sort-Object Time |
        Select-Object -Last 1

    $meaningfulFailures = $incidentResults | Where-Object {
    (
        $_.Category -in @(
            'Wi-Fi',
            'Ethernet',
            'Network Adapter',
            'Power'
        ) -and
        $_.Severity -eq 'Critical'
    ) -or
    $_.Category -in @(
        'DNS Failure',
        'TLS/DTLS',
        'TLS/Certificate',
        'Connectivity',
        'Reconnect Failure',
        'Connection Reset',
        'Server Disconnect',
        'User Disconnect',
        'Session Timeout',
        'Posture Check',
        'Application Crash',
        'Application Hang',
        'Service'
    )
}

    $laterFailure = $meaningfulFailures |
        Where-Object { $_.Time -gt $lastRecovery.Time } |
        Sort-Object Time |
        Select-Object -First 1

    if (-not $laterFailure) {
        Write-Assessment "Recovery: F5 connectivity was successfully re-established at approximately $($lastRecovery.Time.ToString('HH:mm:ss'))." -Color Green
    }
}
}

"`r`n=== Assessment ===`r`n" | Add-Content -LiteralPath $outputPath
$assessmentOutput | Add-Content -LiteralPath $outputPath
$normalReportOtherResults = @(
    $normalReportOtherResults | Where-Object {
        -not (
            $_.Source -eq 'Windows' -and
            $_.Provider -eq 'Microsoft-Windows-Kernel-PnP' -and
            $_.EventID -eq 225
        )
    }
)

if ($normalReportOtherResults) {
    "`r`n=== Other Potentially Relevant Events ===`r`n" |
        Add-Content -LiteralPath $outputPath

    $groupedOther = $normalReportOtherResults |
        Group-Object {
            if ($_.Source -eq 'F5 Log') {
                $message = $_.RawLine
                $message = $message -replace '^\d{4}-\d{2}-\d{2},\d{2}:\d{2}:\d{2}:\d{3},\s*',''
                $message = $message -replace '^\d+,\d+,[^,]*,\s*\d+,\s*',''
                $message = $message -replace '0x[0-9A-Fa-f]+','<HEX>'
                $message = $message -replace '\b\d+\b','<N>'

                '{0}|{1}|{2}' -f $_.Source, $_.Provider, $message
            }
            else {
                '{0}|{1}|{2}|{3}' -f $_.Source, $_.Provider, $_.EventID, $_.Description
            }
        }

    foreach ($group in $groupedOther) {
        $event = $group.Group | Sort-Object Time | Select-Object -First 1

        $detail = if ($event.RawLine) {
            $raw = $event.RawLine

            if ($raw.Length -gt 300) {
                $raw = $raw.Substring(0,297) + '...'
            }

            "`r`n  Detail: $raw"
        }
        else {
            ''
        }

        @"
$($event.Time.ToString('yyyy-MM-dd HH:mm:ss')) [$($event.Severity)] [$($event.Category)]
  $($event.Description)
  Source: $($event.Source) | $($event.Provider) | Event: $($event.EventID)$detail
"@ | Add-Content -LiteralPath $outputPath

        if ($group.Count -gt 1) {
            $last = $group.Group | Sort-Object Time | Select-Object -Last 1

            "  Repeated $($group.Count) times through $($last.Time.ToString('HH:mm:ss')).`r`n" |
                Add-Content -LiteralPath $outputPath
        }
        else {
            '' | Add-Content -LiteralPath $outputPath
        }
    }
}
if (-not $results -and -not $normalReportOtherResults) {
    Write-Host "`nNo relevant Windows or F5 events were found." -ForegroundColor Yellow
}

"`r`nF5 files examined:" | Add-Content -LiteralPath $outputPath

if ($f5Files) {
    $f5Files.FullName |
        Sort-Object -Unique |
        ForEach-Object {
            "  $_" | Add-Content -LiteralPath $outputPath
        }
}
else {
    '  No known F5 client log files were found.' |
        Add-Content -LiteralPath $outputPath
}
Write-Host "`nFull diagnostic report saved to: $outputPath" -ForegroundColor Green
if ($VerboseOutput) {
    @"
F5 BIG-IP VPN Disconnect Analyzer - Verbose Diagnostic Data
Investigation window: $($startTime.ToString('MM/dd/yyyy HH:mm')) - $($endTime.ToString('HH:mm'))
Generated: $(Get-Date -Format 'MM/dd/yyyy HH:mm:ss')

This file contains all collected Windows and F5 events, including events
that were filtered, grouped, or excluded from incident detection.

=== ALL COLLECTED EVENTS ===

"@ | Set-Content -LiteralPath $verboseOutputPath

    $allVerboseEvents = @($verboseWindows) + @($verboseF5) | Sort-Object Time

    foreach ($event in $allVerboseEvents) {
@"
$($event.Time.ToString('yyyy-MM-dd HH:mm:ss')) [$($event.Severity)] [$($event.Category)] Known=$($event.Known)
Description: $($event.Description)
Source: $($event.Source)
Provider: $($event.Provider)
EventID: $($event.EventID)
Raw: $($event.RawLine)

"@ | Add-Content -LiteralPath $verboseOutputPath
    }

    Write-Host "Verbose diagnostic report saved to: $verboseOutputPath" -ForegroundColor Green
}
if ($interactiveLaunch) {
    Write-Host ''
    Read-Host 'Press ENTER to close'
}
