$rawInput = [Console]::In.ReadLine()
$logPath = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"

try {
    $event = $rawInput | ConvertFrom-Json
    $targetPid = $event.process.pid
    $cmdLine = $event.process.command_line

    if ($targetPid) {
        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
        Add-Content -Path $logPath -Value "$(Get-Date -Format o) [BLOCKED] Terminated certutil PID=$targetPid"
    }

    if ($cmdLine -match '([a-zA-Z]:\\[^\s"]+\.(exe|dll|ps1|bat|vbs|hta|txt))') {
        $droppedFile = $Matches[1]
        Start-Sleep -Milliseconds 500
        if (Test-Path $droppedFile) {
            Remove-Item -Path $droppedFile -Force -ErrorAction SilentlyContinue
            Add-Content -Path $logPath -Value "$(Get-Date -Format o) [REMEDIATED] Deleted staged payload: $droppedFile"
        }
    }
} catch {
    Add-Content -Path $logPath -Value "$(Get-Date -Format o) [ERROR] Active Response failed: $_"
}
