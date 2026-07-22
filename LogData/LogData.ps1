<#
Nom : logdata.ps1
Objectif :
- Afficher en direct les processus qui communiquent sur le réseau
- Garder un historique cumulé depuis le lancement du script
- Afficher uniquement dans le terminal
- Aucun fichier généré
- Aucun droit administrateur requis

Limite :
- Sans droits admin, Windows ne permet pas de récupérer proprement l'historique 30 jours en Mo/Go par application.
- Ce script historise à partir du moment où il est lancé.
#>

# ==========================
# PARAMETRES
# ==========================

$IntervalSeconds = 5
$TopLive = 15
$TopHistory = 20

# ==========================
# VARIABLES HISTORIQUE
# ==========================

$StartTime = Get-Date
$History = @{}

# ==========================
# FONCTIONS
# ==========================

function Get-RemoteType {
    param([string]$Address)

    if ([string]::IsNullOrWhiteSpace($Address)) {
        return "Unknown"
    }

    if (
        $Address -eq "127.0.0.1" -or
        $Address -eq "::1" -or
        $Address -eq "0.0.0.0" -or
        $Address -eq "::"
    ) {
        return "Local"
    }

    if ($Address -like "10.*") {
        return "Private"
    }

    if ($Address -like "192.168.*") {
        return "Private"
    }

    if ($Address -match "^172\.(1[6-9]|2[0-9]|3[0-1])\.") {
        return "Private"
    }

    if ($Address -like "169.254.*") {
        return "LinkLocal"
    }

    return "Internet"
}

function Get-ProcessNameSafe {
    param([int]$ProcessId)

    try {
        return (Get-Process -Id $ProcessId -ErrorAction Stop).ProcessName
    }
    catch {
        return "Unknown"
    }
}

function Get-ProcessPathSafe {
    param([int]$ProcessId)

    try {
        $p = Get-Process -Id $ProcessId -ErrorAction Stop

        if ($p.Path) {
            return $p.Path
        }

        return "AccessDeniedOrUnavailable"
    }
    catch {
        return "AccessDeniedOrUnavailable"
    }
}

function Get-NetworkConnectionsNoAdmin {

    $results = @()

    try {
        $connections = Get-NetTCPConnection -State Established -ErrorAction Stop

        foreach ($c in $connections) {
            $results += [PSCustomObject]@{
                Protocol      = "TCP"
                LocalAddress  = $c.LocalAddress
                LocalPort     = $c.LocalPort
                RemoteAddress = $c.RemoteAddress
                RemotePort    = $c.RemotePort
                State         = $c.State
                ProcessId     = $c.OwningProcess
                Source        = "Get-NetTCPConnection"
            }
        }
    }
    catch {
        $netstat = netstat -ano -p tcp | Select-String "ESTABLISHED"

        foreach ($line in $netstat) {
            $clean = ($line.ToString() -replace "\s+", " ").Trim()
            $parts = $clean.Split(" ")

            if ($parts.Count -ge 5) {
                $local = $parts[1]
                $remote = $parts[2]
                $state = $parts[3]
                $pidText = $parts[4]

                $localAddress = $local
                $localPort = ""
                $remoteAddress = $remote
                $remotePort = ""

                if ($local -match "(.+):(\d+)$") {
                    $localAddress = $matches[1]
                    $localPort = $matches[2]
                }

                if ($remote -match "(.+):(\d+)$") {
                    $remoteAddress = $matches[1]
                    $remotePort = $matches[2]
                }

                $pidValue = 0
                [int]::TryParse($pidText, [ref]$pidValue) | Out-Null

                $results += [PSCustomObject]@{
                    Protocol      = "TCP"
                    LocalAddress  = $localAddress
                    LocalPort     = $localPort
                    RemoteAddress = $remoteAddress
                    RemotePort    = $remotePort
                    State         = $state
                    ProcessId     = $pidValue
                    Source        = "netstat"
                }
            }
        }
    }

    return $results
}

function Update-History {
    param(
        [array]$Connections
    )

    $now = Get-Date

    foreach ($conn in $Connections) {

        if (-not $conn.ProcessId -or $conn.ProcessId -eq 0) {
            continue
        }

        $processName = Get-ProcessNameSafe -ProcessId $conn.ProcessId
        $processPath = Get-ProcessPathSafe -ProcessId $conn.ProcessId
        $remoteType = Get-RemoteType -Address $conn.RemoteAddress

        $key = "$($conn.ProcessId)|$processName|$processPath"

        if (-not $History.ContainsKey($key)) {
            $History[$key] = [PSCustomObject]@{
                ProcessId              = $conn.ProcessId
                ProcessName            = $processName
                ProcessPath            = $processPath
                FirstSeen              = $now
                LastSeen               = $now
                TotalObservations      = 0
                InternetObservations   = 0
                PrivateObservations    = 0
                LocalObservations      = 0
                LinkLocalObservations  = 0
                UnknownObservations    = 0
                RemoteIPs              = New-Object System.Collections.Generic.HashSet[string]
                RemotePorts            = New-Object System.Collections.Generic.HashSet[string]
            }
        }

        $item = $History[$key]

        $item.LastSeen = $now
        $item.TotalObservations++

        switch ($remoteType) {
            "Internet"  { $item.InternetObservations++ }
            "Private"   { $item.PrivateObservations++ }
            "Local"     { $item.LocalObservations++ }
            "LinkLocal" { $item.LinkLocalObservations++ }
            default     { $item.UnknownObservations++ }
        }

        if (-not [string]::IsNullOrWhiteSpace($conn.RemoteAddress)) {
            [void]$item.RemoteIPs.Add($conn.RemoteAddress)
        }

        if (-not [string]::IsNullOrWhiteSpace([string]$conn.RemotePort)) {
            [void]$item.RemotePorts.Add([string]$conn.RemotePort)
        }
    }
}

function Get-LiveSummary {
    param(
        [array]$Connections
    )

    $Connections |
        Where-Object { $_.ProcessId -and $_.ProcessId -ne 0 } |
        ForEach-Object {
            $processName = Get-ProcessNameSafe -ProcessId $_.ProcessId
            $processPath = Get-ProcessPathSafe -ProcessId $_.ProcessId
            $remoteType = Get-RemoteType -Address $_.RemoteAddress

            [PSCustomObject]@{
                ProcessId     = $_.ProcessId
                ProcessName   = $processName
                ProcessPath   = $processPath
                RemoteAddress = $_.RemoteAddress
                RemotePort    = $_.RemotePort
                RemoteType    = $remoteType
            }
        } |
        Group-Object ProcessId, ProcessName, ProcessPath |
        ForEach-Object {
            $first = $_.Group | Select-Object -First 1

            [PSCustomObject]@{
                PID                  = $first.ProcessId
                Process              = $first.ProcessName
                ConnexionsActuelles  = $_.Count
                Internet             = ($_.Group | Where-Object { $_.RemoteType -eq "Internet" }).Count
                Prive                = ($_.Group | Where-Object { $_.RemoteType -eq "Private" }).Count
                Local                = ($_.Group | Where-Object { $_.RemoteType -eq "Local" }).Count
                IP_Distantes_Uniques = ($_.Group | Select-Object -ExpandProperty RemoteAddress -Unique).Count
                Ports_Uniques        = ($_.Group | Select-Object -ExpandProperty RemotePort -Unique).Count
                Chemin               = $first.ProcessPath
            }
        } |
        Sort-Object ConnexionsActuelles -Descending
}

function Get-HistorySummary {

    $History.Values |
        ForEach-Object {
            [PSCustomObject]@{
                PID                    = $_.ProcessId
                Process                = $_.ProcessName
                ObservationsCumulees   = $_.TotalObservations
                InternetCumule         = $_.InternetObservations
                PriveCumule            = $_.PrivateObservations
                LocalCumule            = $_.LocalObservations
                IP_Distantes_Uniques   = $_.RemoteIPs.Count
                Ports_Uniques          = $_.RemotePorts.Count
                PremiereDetection      = $_.FirstSeen.ToString("HH:mm:ss")
                DerniereDetection      = $_.LastSeen.ToString("HH:mm:ss")
                Chemin                 = $_.ProcessPath
            }
        } |
        Sort-Object ObservationsCumulees -Descending
}

# ==========================
# BOUCLE PRINCIPALE
# ==========================

while ($true) {

    $now = Get-Date
    $elapsed = New-TimeSpan -Start $StartTime -End $now

    $connections = Get-NetworkConnectionsNoAdmin
    Update-History -Connections $connections

    $liveSummary = Get-LiveSummary -Connections $connections
    $historySummary = Get-HistorySummary

    Clear-Host

    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " MONITORING RESEAU LIVE - SANS ADMIN - TERMINAL UNIQUEMENT" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "Machine        : $env:COMPUTERNAME"
    Write-Host "Utilisateur    : $env:USERNAME"
    Write-Host "Debut          : $($StartTime.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Host "Maintenant     : $($now.ToString('yyyy-MM-dd HH:mm:ss'))"
    Write-Host "Duree collecte : $($elapsed.ToString('hh\:mm\:ss'))"
    Write-Host "Rafraichissement : toutes les $IntervalSeconds secondes"
    Write-Host "Arret          : CTRL + C"
    Write-Host "============================================================" -ForegroundColor Cyan

    Write-Host ""
    Write-Host "LIVE - Processus avec connexions actives maintenant" -ForegroundColor Green
    Write-Host "------------------------------------------------------------" -ForegroundColor Green

    if ($liveSummary -and $liveSummary.Count -gt 0) {
        $liveSummary |
            Select-Object -First $TopLive PID, Process, ConnexionsActuelles, Internet, Prive, Local, IP_Distantes_Uniques, Ports_Uniques |
            Format-Table -AutoSize
    }
    else {
        Write-Host "Aucune connexion active observee." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "HISTORIQUE CUMULE DEPUIS LE LANCEMENT DU SCRIPT" -ForegroundColor Magenta
    Write-Host "------------------------------------------------------------" -ForegroundColor Magenta

    if ($historySummary -and $historySummary.Count -gt 0) {
        $historySummary |
            Select-Object -First $TopHistory PID, Process, ObservationsCumulees, InternetCumule, PriveCumule, LocalCumule, IP_Distantes_Uniques, Ports_Uniques, PremiereDetection, DerniereDetection |
            Format-Table -AutoSize
    }
    else {
        Write-Host "Historique vide pour le moment." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "NOTE IMPORTANTE" -ForegroundColor Yellow
    Write-Host "Sans droits administrateur, ce script ne peut pas afficher les Mo/Go exacts ni l'historique Windows 30 jours par application." -ForegroundColor Yellow
    Write-Host "Il affiche les connexions actives et un historique cumule depuis le lancement." -ForegroundColor Yellow

    Start-Sleep -Seconds $IntervalSeconds
}
