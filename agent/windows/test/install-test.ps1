# End-to-end test of firewallcerts-agent.msi on a Windows host (run elevated).
# Starts the mock control plane, installs the MSI, checks the service enrolls,
# polls, locks down its data (also when a failed install left the folder
# behind), restarts after a crash, and uninstalls cleanly.
#
#   pwsh agent/windows/test/install-test.ps1 -Msi agent/windows/dist/firewallcerts-agent.msi

param([Parameter(Mandatory)][string]$Msi, [string]$LegacyMsi)
$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path $Msi).Path
$Url = 'http://127.0.0.1:8787'
$DataDir = Join-Path $env:ProgramData 'FirewallCerts\Agent'
$InstallDir = Join-Path $env:ProgramFiles 'FirewallCerts\Agent'
$Shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\FirewallCerts Agent Status.url'
$Logs = (Get-Location).Path   # msiexec logs land here

function DumpLogs {
  Write-Host '--- data folder permissions'
  icacls $DataDir /T 2>&1 | Out-Host
  Get-ChildItem "$DataDir\logs", "$env:WINDIR\SystemTemp\firewallcerts-agent-installer.log" -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "--- $($_.Name)"; Get-Content $_.FullName -Tail 40 -ErrorAction Continue
  }
}

function Fail($msg) { Write-Host "FAIL: $msg" -ForegroundColor Red; DumpLogs; exit 1 }
function Pass($msg) { Write-Host "ok: $msg" -ForegroundColor Green }
function Msiexec([string[]]$ArgList) {
  $p = Start-Process msiexec.exe -ArgumentList $ArgList -Wait -PassThru
  return $p.ExitCode
}
# POST a form and return the response without following a redirect
# (Invoke-WebRequest -MaximumRedirection 0 throws on a 303 in PowerShell 7).
function PostNoRedirect([string]$Uri, [hashtable]$Form, [hashtable]$Headers) {
  $h = [System.Net.Http.HttpClientHandler]::new(); $h.AllowAutoRedirect = $false
  $c = [System.Net.Http.HttpClient]::new($h)
  $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $Uri)
  foreach ($k in $Headers.Keys) { [void]$req.Headers.TryAddWithoutValidation($k, $Headers[$k]) }
  $pairs = [System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string,string]]]::new()
  foreach ($k in $Form.Keys) { $pairs.Add([System.Collections.Generic.KeyValuePair[string,string]]::new($k, [string]$Form[$k])) }
  $req.Content = [System.Net.Http.FormUrlEncodedContent]::new($pairs)
  $r = $c.SendAsync($req).GetAwaiter().GetResult()
  [pscustomobject]@{ StatusCode = [int]$r.StatusCode; Location = [string]$r.Headers.Location }
}
function Stats { Invoke-RestMethod "$Url/_stats" }
function WaitFor([scriptblock]$Cond, [string]$What, [int]$Seconds = 60) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  while ((Get-Date) -lt $deadline) { if (& $Cond) { return } Start-Sleep -Seconds 2 }
  Fail "timed out waiting for $What"
}
$mock = Start-Process node -ArgumentList (Join-Path $PSScriptRoot 'mock-control-plane.js') -PassThru -NoNewWindow
try {
  WaitFor { try { Stats; $true } catch { $false } } 'mock control plane' 15

  # 1. normal install: no token on the command line, over a data folder left
  #    behind by an earlier failed install (a rollback doesn't remove it)
  New-Item -ItemType Directory -Force "$DataDir\logs" | Out-Null
  Set-Content "$DataDir\logs\installer.log" 'left over from an earlier install'
  $code = Msiexec @('/i', "`"$Msi`"", "CONTROL_PLANE_URL=$Url", 'AGENT_NAME="ci agent"', '/qn', '/l*v', "`"$Logs\install.log`"")
  if ($code -ne 0) { Fail "install exited $code" }
  Pass 'installed without an enrollment token'

  WaitFor { try { (Invoke-RestMethod 'http://127.0.0.1:47801/status.json').phase -eq 'needs_enrollment' } catch { $false } } 'the agent to ask for a token' 60
  if ((Stats).enrolls -ne 0) { Fail 'agent enrolled without a token' }
  Pass 'agent is waiting for a token'

  # 2. enter the token on the agent's Connect page, as a user would
  $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
  $form = (Invoke-WebRequest 'http://127.0.0.1:47801/connect' -WebSession $s -UseBasicParsing).Content
  if ($form -notmatch 'name="token" value="([^"]+)"') { Fail 'no form token on the Connect page' }
  $ftok = $Matches[1]
  $body = @{ token = $ftok; url = $Url; enroll_token = 'test-token' }
  $bad = PostNoRedirect 'http://127.0.0.1:47801/connect' $body @{}
  if ($bad.StatusCode -ne 403) { Fail "POST without Origin returned $($bad.StatusCode), expected 403" }
  $ok = PostNoRedirect 'http://127.0.0.1:47801/connect' $body @{ Origin = 'http://127.0.0.1:47801' }
  if ($ok.StatusCode -ne 303 -or $ok.Location -notmatch '/firewalls') { Fail "connect returned $($ok.StatusCode) -> $($ok.Location)" }
  Pass 'token entered on the Connect page (cross-origin post refused)'

  $svc = Get-CimInstance Win32_Service -Filter "Name='FirewallCertsAgent'"
  if (-not $svc) { Fail 'service not registered' }
  if ($svc.StartMode -ne 'Auto') { Fail "start mode is $($svc.StartMode)" }
  if ($svc.StartName -notmatch 'LocalService') { Fail "runs as $($svc.StartName)" }
  Pass "service registered (auto start, $($svc.StartName))"

  WaitFor { (Stats).polls -ge 1 } 'the agent to enroll and poll' 90
  $s = Stats
  if ($s.enrolls -ne 1) { Fail "enrolled $($s.enrolls) times" }
  if ($s.lastAuth -ne 'Bearer agent-1.secret-1') { Fail "polled with '$($s.lastAuth)'" }
  Pass "enrolled and polling (agent version $($s.lastVersion))"

  $cfg = Get-Content "$DataDir\config.json" -Raw | ConvertFrom-Json
  if ($cfg.PSObject.Properties.Name -contains 'ENROLL_TOKEN') { Fail 'config.json holds an enrollment token' }
  if ($cfg.CONTROL_PLANE_URL -ne $Url -or $cfg.AGENT_NAME -ne 'ci agent') { Fail "config.json: $($cfg | ConvertTo-Json -Compress)" }
  if (-not (Test-Path "$DataDir\agent.json")) { Fail 'agent.json missing' }
  if (-not (Select-String -Path "$DataDir\logs\installer.log" -Pattern 'configure: ok' -Quiet)) { Fail 'installer.log has no configure: ok' }
  Pass 'config written, no token stored'

  $st = Invoke-RestMethod 'http://127.0.0.1:47801/status.json'
  if (-not $st.connected -or $st.agentId -ne 'agent-1' -or $st.agentName -ne 'ci agent') { Fail "status page: $($st | ConvertTo-Json -Compress)" }
  $html = (Invoke-WebRequest 'http://127.0.0.1:47801/' -UseBasicParsing).Content
  if ($html -notmatch 'Connected') { Fail 'status page does not say Connected' }
  if (-not (Test-Path $Shortcut)) { Fail "Start menu shortcut missing: $Shortcut" }
  Pass 'status page reports connected; Start menu shortcut installed'

  $acl = Get-Acl $DataDir
  if (-not $acl.AreAccessRulesProtected) { Fail 'data folder still inherits permissions' }
  $who = $acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique
  $extra = $who | Where-Object { $_ -notin @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-19') }
  if ($extra) { Fail "unexpected access to the data folder: $extra" }
  Pass "data folder limited to SYSTEM, Administrators, LocalService"

  # 3. crash recovery: kill the agent, the service should bring it back
  $before = (Stats).polls
  Get-Process firewallcerts-agent | Stop-Process -Force
  Start-Sleep -Seconds 3
  WaitFor { (Get-Process firewallcerts-agent -ErrorAction SilentlyContinue) -and (Stats).polls -gt $before + 1 } 'the agent to restart' 90
  Pass 'agent restarted after being killed'

  # 4. uninstall removes the service, program files and data
  $code = Msiexec @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$Logs\uninstall.log`"")
  if ($code -ne 0) { Fail "uninstall exited $code" }
  if (Get-Service FirewallCertsAgent -ErrorAction SilentlyContinue) { Fail 'service still registered' }
  if (Test-Path $InstallDir) { Fail "$InstallDir still exists" }
  if (Test-Path $DataDir) { Fail "$DataDir still exists" }
  if (Test-Path $Shortcut) { Fail 'Start menu shortcut still exists' }
  Pass 'uninstalled cleanly'

  # 6. upgrade from the agent's earlier CertPortal-named release: it must stay
  #    connected (same credentials) and its data must move to the new folder
  if ($LegacyMsi) {
    $LegacyData = Join-Path $env:ProgramData 'CertPortal\Agent'
    $code = Msiexec @('/i', "`"$((Resolve-Path $LegacyMsi).Path)`"", "CONTROL_PLANE_URL=$Url", 'ENROLL_TOKEN=test-token', 'AGENT_NAME="legacy agent"', '/qn', '/l*v', "`"$Logs\legacy-install.log`"")
    if ($code -ne 0) { Fail "legacy install exited $code" }
    WaitFor { Test-Path "$LegacyData\agent.json" } 'the legacy agent to enroll' 90
    $before = (Stats).enrolls
    Set-Content "$LegacyData\firewalls.json" '{"00000000-0000-0000-0000-000000000001":{"name":"fw","key":"v1:x:y:z"}}'
    Pass 'legacy CertPortal agent installed and enrolled'

    $code = Msiexec @('/i', "`"$Msi`"", '/qn', '/l*v', "`"$Logs\upgrade.log`"")
    if ($code -ne 0) { Fail "upgrade exited $code" }
    if (Get-Service CertPortalAgent -ErrorAction SilentlyContinue) { Fail 'old CertPortalAgent service still registered after upgrade' }
    if (-not (Get-Service FirewallCertsAgent -ErrorAction SilentlyContinue)) { Fail 'FirewallCertsAgent service missing after upgrade' }
    if (Test-Path $LegacyData) { Fail "old data folder still exists: $LegacyData" }
    if (-not (Test-Path "$DataDir\agent.json") -or -not (Test-Path "$DataDir\firewalls.json")) { Fail 'credentials or firewall keys not moved to the new folder' }
    $pollsBefore = (Stats).polls
    WaitFor { (Stats).polls -gt $pollsBefore + 1 } 'the upgraded agent to poll' 90
    if ((Stats).enrolls -ne $before) { Fail 'upgraded agent re-enrolled instead of keeping its credentials' }
    $acl = Get-Acl $DataDir
    if (-not $acl.AreAccessRulesProtected) { Fail 'new data folder inherits permissions after migration' }
    Pass 'upgraded over the CertPortal agent: service replaced, data moved, still connected without a new token'
    $code = Msiexec @('/x', "`"$Msi`"", '/qn')
    if ($code -ne 0) { Fail "uninstall after upgrade exited $code" }
    if (Test-Path $DataDir) { Fail "data folder left after uninstalling the upgraded agent: $DataDir" }
  }

  # 5. unattended install (Intune/SCCM): token passed to msiexec, kept out of the log
  $before = (Stats).enrolls
  $code = Msiexec @('/i', "`"$Msi`"", "CONTROL_PLANE_URL=$Url", 'ENROLL_TOKEN=test-token', 'AGENT_NAME="ci agent"', '/qn', '/l*v', "`"$Logs\install-unattended.log`"")
  if ($code -ne 0) { Fail "unattended install exited $code" }
  if (Select-String -Path "$Logs\install-unattended.log" -Pattern 'test-token' -Quiet) { Fail 'enrollment token appears in the install log' }
  WaitFor { (Stats).enrolls -gt $before } 'the unattended agent to enroll' 90
  $cfg = Get-Content "$DataDir\config.json" -Raw | ConvertFrom-Json
  if ($cfg.PSObject.Properties.Name -contains 'ENROLL_TOKEN') { Fail 'config.json still holds the enrollment token after enrolling' }
  Pass 'unattended install enrolled; token kept out of the log and removed after use'
  $code = Msiexec @('/x', "`"$Msi`"", '/qn')
  if ($code -ne 0) { Fail "second uninstall exited $code" }
}
catch { Write-Host "FAIL: $_" -ForegroundColor Red; DumpLogs; throw }
finally {
  Stop-Process -Id $mock.Id -ErrorAction SilentlyContinue
}
Write-Host 'all checks passed' -ForegroundColor Green
