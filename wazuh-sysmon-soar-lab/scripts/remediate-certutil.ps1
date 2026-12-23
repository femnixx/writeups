param([string]$AlertJson)

$LogPath = "C:\Program Files (x86)\ossec-agent\active-responses.log"

function Write-Log {
    param([string]$Message)
    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogPath -Value "[$Timestamp] $Message"
}

try {
    if ([string]::IsNullOrWhiteSpace($AlertJson)) {
        Write-Log "ERROR: No alert JSON received on stdin."
        exit 1
    }

    $Alert = $AlertJson | ConvertFrom-Json

    $RuleId = $Alert.rule.id
    $RuleLevel = $Alert.rule.level
    $AgentName = $Alert.agent.name

    Write-Log "Received alert - rule_id:$RuleId level:$RuleLevel agent:$AgentName"

    if ($RuleLevel -lt 12) {
        Write-Log "Skipping remediation - severity below containment threshold."
        exit 0
    }

    $Process = $Alert.data.win.eventdata

    $TargetPid = $Process.process_id
    $TargetPath = $Process.process_command_line
    $TargetImage = $Process.process_image

    if (-not [string]::IsNullOrWhiteSpace($TargetPid)) {
        Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
        Write-Log "Terminated malicious process pid:$TargetPid image:$TargetImage"
    } else {
        Write-Log "WARN: process.pid not present in alert; skipping process termination."
    }

    $StagedPayload = "C:\Users\Public\staged_payload.txt"
    if (Test-Path -Path $StagedPayload) {
        Remove-Item -Path $StagedPayload -Force -ErrorAction SilentlyContinue
        Write-Log "Deleted staged payload: $StagedPayload"
    } else {
        Write-Log "Staged payload not present: $StagedPayload"
    }

    if (-not [string]::IsNullOrWhiteSpace($TargetPath)) {
        $Matches = [regex]::Matches($TargetPath, 'C:\\Users\\Public\\staged_payload\.txt', 'IgnoreCase')
        if ($Matches.Success) {
            if (Test-Path -Path $StagedPayload) {
                Remove-Item -Path $StagedPayload -Force -ErrorAction SilentlyContinue
                Write-Log "Deleted staged payload parsed from command_line: $StagedPayload"
            }
        }
    }

    Write-Log "Containment complete for alert rule_id:$RuleId."
    exit 0
} catch {
    Write-Log "ERROR: Remediation failed - $($_.Exception.Message)"
    exit 1
}
