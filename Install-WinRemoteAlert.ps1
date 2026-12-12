<#
.SYNOPSIS
    Richtet Event-basierte Push-Alarme für Remote-Logins und neue Dienste ein.
.PARAMETER NtfyTopic
    Topic-Name für ntfy (wie ein Passwort behandeln).
.PARAMETER NtfyServer
    Optional eigener ntfy-Server (Default: https://ntfy.sh).
.PARAMETER WebhookUrl
    Optional Discord/Slack-Webhook.
.PARAMETER InstallDir
    Zielpfad (Default: C:\ProgramData\WinRemoteAlert).
#>

[CmdletBinding()]
param(
    [string]$NtfyTopic  = "",
    [string]$NtfyServer = "https://ntfy.sh",
    [string]$WebhookUrl = "",
    [string]$InstallDir = "C:\ProgramData\WinRemoteAlert"
)

$ErrorActionPreference = "Stop"
$TaskFolder = "\WinRemoteAlert\"

$CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Admin-Rechte erforderlich."
    exit 1
}

if ([string]::IsNullOrWhiteSpace($NtfyTopic) -and [string]::IsNullOrWhiteSpace($WebhookUrl)) {
    $NtfyTopic = Read-Host "ntfy Topic (leer lassen für Webhook)"
    if ([string]::IsNullOrWhiteSpace($NtfyTopic)) {
        $WebhookUrl = Read-Host "Webhook-URL"
    }
}

if ([string]::IsNullOrWhiteSpace($NtfyTopic) -and [string]::IsNullOrWhiteSpace($WebhookUrl)) {
    Write-Error "Kein Ziel für Benachrichtigungen angegeben."
    exit 1
}

$StateDir = Join-Path $InstallDir "state"
New-Item -Path $InstallDir, $StateDir -ItemType Directory -Force | Out-Null

# Vererbung kappen und ACLs auf SYSTEM + Admins beschränken, da die Tasks als SYSTEM laufen.
# SIDs statt Gruppennamen nutzen, sonst knallt es auf nicht-englischen Windows-Installationen.
$Acl = Get-Acl $InstallDir
$Acl.SetAccessRuleProtection($true, $false)
$SidSystem = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
$SidAdmins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
$Acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidSystem, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
$Acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($SidAdmins, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
Set-Acl -Path $InstallDir -AclObject $Acl

# GUID für Subcategory "Logon" (4624/4625) – umgeht Lokalisierungsprobleme bei auditpol
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null

$ConfigPath = Join-Path $InstallDir "config.json"
$ConfigJson = @{
    NtfyServer      = $NtfyServer.TrimEnd('/')
    NtfyTopic       = $NtfyTopic.Trim()
    WebhookUrl      = $WebhookUrl.Trim()
    CooldownSeconds = 60
} | ConvertTo-Json

# UTF-8 mit BOM erzwingen, sonst verschluckt sich PowerShell 5.1 an Umlauten
[System.IO.File]::WriteAllText($ConfigPath, $ConfigJson, [System.Text.UTF8Encoding]::new($true))

$AlertScriptPath = Join-Path $InstallDir "SecurityAlert.ps1"
$AlertScriptContent = @'
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Logon", "RDP", "Service", "SysmonNet", "Test")]
    [string]$Category,

    [long]$RecordId = 0
)

# PS 5.1 nutzt unter SYSTEM teils noch TLS 1.0/1.1 als Default
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$BaseDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigPath = Join-Path $BaseDir "config.json"
$LogFile    = Join-Path $BaseDir "alerts.log"
$StateDir   = Join-Path $BaseDir "state"
$Computer   = $env:COMPUTERNAME

if (-not (Test-Path $ConfigPath)) { exit 1 }
$Config = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json

function Write-FallbackLog {
    param([string]$Text)
    Add-Content -Path $LogFile -Value "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Text" -Encoding UTF8 -ErrorAction SilentlyContinue
}

function Test-RateLimit {
    param([string]$Key)
    $SafeKey   = ($Key -replace '[^a-zA-Z0-9_-]', '_')
    $StateFile = Join-Path $StateDir "$SafeKey.txt"
    $Now       = Get-Date
    if (Test-Path $StateFile) {
        if (($Now - (Get-Item $StateFile).LastWriteTime).TotalSeconds -lt $Config.CooldownSeconds) {
            return $true
        }
    }
    Set-Content -Path $StateFile -Value $Now.ToString("o") -Force -ErrorAction SilentlyContinue
    return $false
}

function Send-Alert {
    param(
        [string]$Title,
        [string]$Body,
        [string]$Priority = "high",
        [string]$Tags = "warning",
        [string]$RateLimitKey = ""
    )

    Write-FallbackLog "$Title | $($Body -replace "`n", " | ")"

    if (-not [string]::IsNullOrWhiteSpace($RateLimitKey) -and (Test-RateLimit -Key $RateLimitKey)) {
        return
    }

    if (-not [string]::IsNullOrWhiteSpace($Config.NtfyTopic)) {
        try {
            $Uri = "$($Config.NtfyServer)/$($Config.NtfyTopic)"
            $Headers = @{ "Title" = $Title; "Priority" = $Priority; "Tags" = $Tags }
            Invoke-RestMethod -Uri $Uri -Method Post -Body ([System.Text.Encoding]::UTF8.GetBytes($Body)) -Headers $Headers -TimeoutSec 10 | Out-Null
        } catch {
            Write-FallbackLog "ntfy error: $($_.Exception.Message)"
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($Config.WebhookUrl)) {
        try {
            $Payload = @{ content = "**$Title**`n``````n$Body`n``````" } | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri $Config.WebhookUrl -Method Post -Body ([System.Text.Encoding]::UTF8.GetBytes($Payload)) -ContentType "application/json; charset=utf-8" -TimeoutSec 10 | Out-Null
        } catch {
            Write-FallbackLog "webhook error: $($_.Exception.Message)"
        }
    }
}

function Get-ExactEvent {
    param([string]$LogName, [int[]]$Ids, [long]$RecId)
    # Direkter Lookup per EventRecordID verhindert Race Conditions bei parallelen Events
    if ($RecId -gt 0) {
        return Get-WinEvent -LogName $LogName -FilterXPath "*[System[EventRecordID=$RecId]]" -MaxEvents 1 -ErrorAction SilentlyContinue
    }
    return Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids } -MaxEvents 1 -ErrorAction SilentlyContinue
}

function Get-EventDataMap {
    param($EventRecord)
    $Xml = [xml]$EventRecord.ToXml()
    $Map = @{}
    foreach ($Node in $Xml.Event.EventData.Data) {
        if ($Node.Name) { $Map[$Node.Name] = $Node.'#text' }
    }
    return $Map
}

switch ($Category) {
    "Test" {
        Send-Alert -Title "WinRemoteAlert aktiv ($Computer)" -Body "Test-Benachrichtigung zugestellt.`nZeit: $(Get-Date -Format 'dd.MM.yyyy HH:mm:ss')" -Priority "default" -Tags "white_check_mark"
    }

    "Logon" {
        $Ev = Get-ExactEvent -LogName "Security" -Ids @(4624, 4625) -RecId $RecordId
        if (-not $Ev) { exit }
        $D    = Get-EventDataMap $Ev
        $Ip   = $D["IpAddress"]
        $User = $D["TargetUserName"]
        $Type = $D["LogonType"]
        $Time = $Ev.TimeCreated.ToString("dd.MM.yyyy HH:mm:ss")

        if ($Ev.Id -eq 4625) {
            # Nur socketlose System-Events filtern; Loopback-Sockets (127.0.0.1 / ::1) alarmieren
            if ($Ip -in @("-", "") -and $Type -eq "3") { exit }

            Send-Alert -Title "FEHLGESCHLAGENER LOGIN ($Computer)" `
                       -Body "Zeit: $Time`nBenutzer: $User`nLogon-Typ: $Type`nQuell-IP: $Ip`nFehlercode: $($D['SubStatus'])" `
                       -Priority "urgent" -Tags "rotating_light" -RateLimitKey "4625_$Ip_$User"
        }
        elseif ($Ev.Id -eq 4624) {
            if ($Ip -in @("-", "", "127.0.0.1", "::1")) { exit }
            if ($User -match '\$$' -or $User -eq "ANONYMOUS LOGON") { exit }

            # LogonType 3 (SMB/RPC) feuert im Heimnetz ständig – daher nur bei externen IPs melden.
            # LogonType 10 (RDP) wird immer gemeldet.
            $IsPrivateLan = $Ip -match "^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|fe80:)"
            if ($Type -eq "10" -or ($Type -eq "3" -and -not $IsPrivateLan)) {
                Send-Alert -Title "REMOTE-ANMELDUNG ($Computer)" `
                           -Body "Zeit: $Time`nBenutzer: $User`nLogon-Typ: $Type`nQuell-IP: $Ip" `
                           -Priority "high" -Tags "warning" -RateLimitKey "4624_$Ip_$User"
            }
        }
    }

    "RDP" {
        $Ev = Get-ExactEvent -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" -Ids @(21) -RecId $RecordId
        if (-not $Ev) { exit }
        $Xml      = [xml]$Ev.ToXml()
        # local-name() umgeht wechselnde XML-Namespaces bei TerminalServices-Events
        $UserNode = $Xml.SelectSingleNode("//*[local-name()='User']")
        $AddrNode = $Xml.SelectSingleNode("//*[local-name()='Address']")
        $User     = if ($UserNode) { $UserNode.InnerText } else { "Unbekannt" }
        $Addr     = if ($AddrNode) { $AddrNode.InnerText } else { "Unbekannt" }
        $Time     = $Ev.TimeCreated.ToString("dd.MM.yyyy HH:mm:ss")

        if ($Addr -in @("LOKAL", "LOCAL", "", "127.0.0.1", "::1")) { exit }

        Send-Alert -Title "RDP-SITZUNG GESTARTET ($Computer)" `
                   -Body "Zeit: $Time`nBenutzer: $User`nQuell-Adresse: $Addr" `
                   -Priority "urgent" -Tags "desktop_computer" -RateLimitKey "RDP_$Addr_$User"
    }

    "Service" {
        $Ev = Get-ExactEvent -LogName "System" -Ids @(7045) -RecId $RecordId
        if (-not $Ev) { exit }
        $D         = Get-EventDataMap $Ev
        $SvcName   = $D["ServiceName"]
        $ImgPath   = $D["ImagePath"]
        $Time      = $Ev.TimeCreated.ToString("dd.MM.yyyy HH:mm:ss")
        $CleanPath = [Environment]::ExpandEnvironmentVariables($ImgPath.Trim('"'))

        # Pfad-verankerte Whitelist verhindert Bypass über z. B. C:\Temp\GoogleUpdater\evil.exe
        $TrustedSvcPattern = '^(?i)(' +
            'C:\\Windows\\(System32\\(WaaSMedic|Sense|MpSigStub)|SoftwareDistribution\\Download\\.*\\MpSigStub)|' +
            'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\MpSigStub|' +
            'C:\\Program Files( \(x86\))?\\(Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate|Google\\Update\\GoogleUpdate|Google\\GoogleUpdater\\[^\\]+\\updater)' +
        ')\.exe(\s|$)'

        if ($CleanPath -match $TrustedSvcPattern) { exit }

        Send-Alert -Title "NEUER DIENST INSTALLIERT ($Computer)" `
                   -Body "Zeit: $Time`nDienst: $SvcName`nPfad: $ImgPath`nStarttyp: $($D['StartType'])" `
                   -Priority "high" -Tags "gear" -RateLimitKey "SVC_$SvcName"
    }

    "SysmonNet" {
        $Ev = Get-ExactEvent -LogName "Microsoft-Windows-Sysmon/Operational" -Ids @(3) -RecId $RecordId
        if (-not $Ev) { exit }
        $D      = Get-EventDataMap $Ev
        $Image  = $D["Image"]
        $DestIp = $D["DestinationIp"]
        $Port   = $D["DestinationPort"]
        $Time   = $Ev.TimeCreated.ToString("dd.MM.yyyy HH:mm:ss")

        if ($DestIp -match "^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|::1|fe80:)") { exit }

        if ($Image -match "\\(powershell|pwsh|cmd|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript)\.exe$") {
            Send-Alert -Title "VERDÄCHTIGE VERBINDUNG ($Computer)" `
                       -Body "Zeit: $Time`nProzess: $Image`nZiel: $DestIp`:$Port ($($D['DestinationHostname']))" `
                       -Priority "urgent" -Tags "skull" -RateLimitKey "SYSNET_$DestIp"
        }
    }
}
'@

[System.IO.File]::WriteAllText($AlertScriptPath, $AlertScriptContent, [System.Text.UTF8Encoding]::new($true))

function Register-NativeEventTask {
    param(
        [string]$TaskName,
        [string]$Description,
        [string]$Category,
        [string]$SubscriptionXml
    )

    Unregister-ScheduledTask -TaskName $TaskName -TaskPath $TaskFolder -Confirm:$false -ErrorAction SilentlyContinue
    $EscapedSub = [System.Security.SecurityElement]::Escape($SubscriptionXml)

    # Natives Task-XML nötig, weil New-ScheduledTaskTrigger keine Event-Subscriptions + ValueQueries unterstützt
    $TaskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>$Description</Description></RegistrationInfo>
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$EscapedSub</Subscription>
      <ValueQueries>
        <Value name="EventRecordID">Event/System/EventRecordID</Value>
      </ValueQueries>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$AlertScriptPath" -Category $Category -RecordId `$(EventRecordID)</Arguments>
    </Exec>
  </Actions>
</Task>
"@

    Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskFolder -Xml $TaskXml -Force | Out-Null
    Write-Host "[+] Task aktiv: $TaskFolder$TaskName" -ForegroundColor Green
}

$SubLogon = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID=4625 or (EventID=4624 and (EventData[Data[@Name=''LogonType'']=''10''] or EventData[Data[@Name=''LogonType'']=''3''])))]]</Select></Query></QueryList>'
Register-NativeEventTask -TaskName "Alert-RemoteLogon" -Description "Fehlgeschlagene Logins und externe Remote-Anmeldungen" -Category "Logon" -SubscriptionXml $SubLogon

$SubRdp = '<QueryList><Query Id="0" Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"><Select Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">*[System[(EventID=21)]]</Select></Query></QueryList>'
Register-NativeEventTask -TaskName "Alert-RdpSession" -Description "RDP-Sitzungsanmeldungen" -Category "RDP" -SubscriptionXml $SubRdp

$SubService = '<QueryList><Query Id="0" Path="System"><Select Path="System">*[System[Provider[@Name=''Service Control Manager''] and (EventID=7045)]]</Select></Query></QueryList>'
Register-NativeEventTask -TaskName "Alert-NewService" -Description "Neu installierte Windows-Dienste" -Category "Service" -SubscriptionXml $SubService

if (Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue) {
    $SubSysmon = '<QueryList><Query Id="0" Path="Microsoft-Windows-Sysmon/Operational"><Select Path="Microsoft-Windows-Sysmon/Operational">*[System[(EventID=3)]]</Select></Query></QueryList>'
    Register-NativeEventTask -TaskName "Alert-SysmonNetwork" -Description "Ausgehende LOLBin-Verbindungen (Sysmon)" -Category "SysmonNet" -SubscriptionXml $SubSysmon
}

& $AlertScriptPath -Category "Test"
Write-Host "Setup abgeschlossen." -ForegroundColor Green