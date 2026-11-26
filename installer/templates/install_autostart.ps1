$ErrorActionPreference = 'Stop'
$launcher = Join-Path $PSScriptRoot 'Start Device Watch Agent.cmd'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c ""{0}""' -f $launcher)
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName 'Device Watch Agent' -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
Write-Host 'Autostart installed. The agent will run at every sign-in with elevated rights.'
