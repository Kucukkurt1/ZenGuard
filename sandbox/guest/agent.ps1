$ErrorActionPreference = "SilentlyContinue"
$root = "C:\ZenGuard"
$netLog = Join-Path $root "net.jsonl"
$sampleDir = "C:\Sample"
$sysmonLog = "Microsoft-Windows-Sysmon/Operational"

$keep = @{
  1  = @("UtcTime", "ProcessId", "Image", "CommandLine", "ParentProcessId", "ParentImage", "User", "Hashes", "IntegrityLevel")
  3  = @("UtcTime", "ProcessId", "Image", "Protocol", "Initiated", "SourceIp", "SourcePort", "DestinationIp", "DestinationHostname", "DestinationPort")
  5  = @("UtcTime", "ProcessId", "Image")
  11 = @("UtcTime", "ProcessId", "Image", "TargetFilename")
  12 = @("UtcTime", "ProcessId", "Image", "EventType", "TargetObject")
  13 = @("UtcTime", "ProcessId", "Image", "EventType", "TargetObject", "Details")
  14 = @("UtcTime", "ProcessId", "Image", "EventType", "TargetObject", "NewName")
  22 = @("UtcTime", "ProcessId", "Image", "QueryName", "QueryResults")
  23 = @("UtcTime", "ProcessId", "Image", "TargetFilename")
  26 = @("UtcTime", "ProcessId", "Image", "TargetFilename")
}
$execExt = @(".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta")

function Now { [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff") }

$servicesPid = $null
function Start-Services {
  $existing = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*services.ps1*" }
  if ($existing) { $script:servicesPid = $existing[0].ProcessId; return }
  $p = Start-Process powershell.exe -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$root\services.ps1`""
  $script:servicesPid = $p.Id
}

$port = $null
function Open-Port {
  while ($true) {
    try {
      $p = New-Object System.IO.Ports.SerialPort "COM1", 115200, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
      $p.Handshake = [System.IO.Ports.Handshake]::None
      $p.Encoding = New-Object System.Text.UTF8Encoding $false
      $p.NewLine = "`n"
      $p.ReadTimeout = 100
      $p.WriteTimeout = 10000
      $p.WriteBufferSize = 1048576
      $p.Open()
      $script:port = $p
      return
    } catch {
      Start-Sleep -Seconds 2
    }
  }
}

function Send($obj) {
  $obj["now"] = Now
  $line = ConvertTo-Json -InputObject $obj -Compress -Depth 6
  try { $script:port.WriteLine($line) } catch { try { $script:port.Close() } catch {}; Open-Port }
}

$inbox = ""
function Read-Messages {
  $out = @()
  try { $chunk = $script:port.ReadExisting() } catch { $chunk = "" }
  if ($chunk) { $script:inbox += $chunk }
  while ($script:inbox.Contains("`n")) {
    $i = $script:inbox.IndexOf("`n")
    $line = $script:inbox.Substring(0, $i).Trim([char]0, ' ', "`r")
    $script:inbox = $script:inbox.Substring($i + 1)
    if ($line) { try { $out += ($line | ConvertFrom-Json) } catch {} }
  }
  return $out
}

function Last-Record {
  $e = Get-WinEvent -LogName $sysmonLog -MaxEvents 1
  if ($e) { return [long]$e.RecordId } else { return 0 }
}

function Read-Sysmon([long]$after) {
  $xp = "*[System[EventRecordID>$after]]"
  return @(Get-WinEvent -LogName $sysmonLog -FilterXPath $xp -MaxEvents 3000 | Sort-Object RecordId)
}

function Convert-Event($e) {
  $d = @{ id = $e.Id; rid = [long]$e.RecordId }
  $fields = $keep[$e.Id]
  if (-not $fields) { return $null }
  $x = [xml]$e.ToXml()
  foreach ($n in $x.Event.EventData.Data) {
    if ($fields -contains $n.Name) {
      $v = [string]$n.'#text'
      if ($v.Length -gt 600) { $v = $v.Substring(0, 600) }
      $d[$n.Name] = $v
    }
  }
  return $d
}

function Find-Sample($name) {
  for ($i = 0; $i -lt 40; $i++) {
    foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
      if ($drive.DriveType -eq "CDRom" -and $drive.IsReady) {
        $candidate = Join-Path $drive.RootDirectory.FullName $name
        if (Test-Path -LiteralPath $candidate) { return $candidate }
      }
    }
    Start-Sleep -Milliseconds 500
  }
  return $null
}

function Launch($path) {
  $ext = [System.IO.Path]::GetExtension($path).ToLower()
  switch ($ext) {
    { $_ -in ".bat", ".cmd" } { return Start-Process cmd.exe -ArgumentList "/c `"$path`"" -WorkingDirectory $sampleDir -PassThru }
    ".ps1" { return Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$path`"" -WorkingDirectory $sampleDir -PassThru }
    { $_ -in ".vbs", ".js" } { return Start-Process wscript.exe -ArgumentList "`"$path`"" -WorkingDirectory $sampleDir -PassThru }
    ".msi" { return Start-Process msiexec.exe -ArgumentList "/i `"$path`" /qn" -WorkingDirectory $sampleDir -PassThru }
    ".dll" { return Start-Process rundll32.exe -ArgumentList "`"$path`",#1" -WorkingDirectory $sampleDir -PassThru }
    default { return Start-Process -FilePath $path -WorkingDirectory $sampleDir -PassThru }
  }
}

function Port-Snapshot($tree) {
  $rows = @()
  $ids = @($tree.Keys)
  foreach ($c in @(Get-NetTCPConnection | Where-Object { $ids -contains $_.OwningProcess })) {
    $rows += @{ proto = "TCP"; local = [string]$c.LocalAddress; lport = $c.LocalPort; remote = [string]$c.RemoteAddress; rport = $c.RemotePort; state = [string]$c.State; pid = $c.OwningProcess }
  }
  foreach ($u in @(Get-NetUDPEndpoint | Where-Object { $ids -contains $_.OwningProcess })) {
    $rows += @{ proto = "UDP"; local = [string]$u.LocalAddress; lport = $u.LocalPort; remote = ""; rport = 0; state = "Bound"; pid = $u.OwningProcess }
  }
  return $rows
}

function Read-NetLog([ref]$position) {
  $items = @()
  if (-not (Test-Path $netLog)) { return $items }
  try {
    $fs = [System.IO.File]::Open($netLog, "Open", "Read", "ReadWrite")
    if ($fs.Length -lt $position.Value) { $position.Value = 0 }
    $fs.Seek($position.Value, "Begin") | Out-Null
    $reader = New-Object System.IO.StreamReader($fs)
    $text = $reader.ReadToEnd()
    $position.Value = $fs.Position
    $reader.Close()
    foreach ($line in ($text -split "`n")) {
      $line = $line.Trim()
      if ($line) { try { $items += ($line | ConvertFrom-Json) } catch {} }
    }
  } catch {}
  return $items
}

function To-Hash($o) {
  $h = @{}
  foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value }
  return $h
}

function Copy-In($msg) {
  $id = [string]$msg.id
  $name = [string]$msg.name
  $source = Find-Sample $name
  if (-not $source) { Send @{ op = "err"; id = $id; msg = "Dosya CD sürücüsünde bulunamadı." }; return }
  $desk = Join-Path ([Environment]::GetFolderPath("Desktop")) "ZenGuard"
  New-Item -ItemType Directory -Force $desk | Out-Null
  $target = Join-Path $desk $name
  Copy-Item -LiteralPath $source -Destination $target -Force
  Unblock-File -LiteralPath $target
  if (-not (Test-Path -LiteralPath $target)) { Send @{ op = "err"; id = $id; msg = "Dosya masaüstüne kopyalanamadı." }; return }
  Start-Process explorer.exe -ArgumentList $desk
  Send @{ op = "copied"; id = $id; path = $target }
}

function Run-Job($msg) {
  $job = [string]$msg.job
  $name = [string]$msg.name
  $duration = [int]$msg.duration
  $source = Find-Sample $name
  if (-not $source) { Send @{ op = "err"; job = $job; msg = "Dosya CD sürücüsünde bulunamadı." }; return }
  New-Item -ItemType Directory -Force $sampleDir | Out-Null
  $target = Join-Path $sampleDir $name
  Copy-Item -LiteralPath $source -Destination $target -Force
  Unblock-File -LiteralPath $target
  if (-not (Test-Path -LiteralPath $target)) { Send @{ op = "err"; job = $job; msg = "Dosya kopyalanamadı. Defender silmiş olabilir." }; return }

  $last = Last-Record
  $netPos = 0
  if (Test-Path $netLog) { $netPos = (Get-Item $netLog).Length }
  $tree = @{}
  try { $proc = Launch $target } catch {
    Send @{ op = "err"; job = $job; msg = "Dosya başlatılamadı. $($_.Exception.Message)" }
    return
  }
  if (-not $proc) { Send @{ op = "err"; job = $job; msg = "Dosya başlatılamadı. Geçerli bir Windows programı değil." }; return }
  $rootPid = [int]$proc.Id
  $rootSeen = $false
  $tree[$rootPid] = $true
  Send @{ op = "started"; job = $job; pid = $proc.Id }

  $created = @{}
  $lastPorts = ""
  $deadline = (Get-Date).AddSeconds($duration)
  $tick = 0
  $stop = $false
  while (-not $stop) {
    $events = Read-Sysmon $last
    $batch = @()
    foreach ($e in $events) {
      $last = [long]$e.RecordId
      $d = Convert-Event $e
      if (-not $d) { continue }
      $procId = [int]$d["ProcessId"]
      if ($e.Id -eq 1) {
        $parent = [int]$d["ParentProcessId"]
        if ($tree.ContainsKey($parent)) { $tree[$procId] = $true }
        elseif ($procId -eq $rootPid -and -not $rootSeen) { $rootSeen = $true }
        else { $tree.Remove($procId); continue }
      } elseif (-not $tree.ContainsKey($procId)) { continue }
      if ($e.Id -eq 11) {
        $file = [string]$d["TargetFilename"]
        if ($execExt -contains [System.IO.Path]::GetExtension($file).ToLower()) { $created[$file] = $true }
      }
      $batch += $d
      if ($batch.Count -ge 40) { Send @{ op = "evs"; job = $job; list = $batch }; $batch = @() }
    }
    if ($batch.Count -gt 0) { Send @{ op = "evs"; job = $job; list = $batch } }

    $netItems = Read-NetLog ([ref]$netPos)
    if ($netItems.Count -gt 0) {
      $list = @()
      foreach ($n in $netItems) {
        if ($n.kind -eq "dns" -or ($n.pid -and $tree.ContainsKey([int]$n.pid))) { $list += (To-Hash $n) }
      }
      if ($list.Count -gt 0) { Send @{ op = "net"; job = $job; list = $list } }
    }

    if ($tick % 3 -eq 0) {
      $rows = @(Port-Snapshot $tree)
      $sig = ($rows | ForEach-Object { "$($_.proto)$($_.lport)$($_.remote)$($_.rport)$($_.state)" }) -join "|"
      if ($sig -ne $lastPorts) { $lastPorts = $sig; Send @{ op = "ports"; job = $job; list = $rows } }
    }
    if ($tick % 5 -eq 0) { Send @{ op = "hello"; pid = $PID } }

    foreach ($m in (Read-Messages)) { if ($m.op -eq "stop" -and [string]$m.job -eq $job) { $stop = $true } }
    if ((Get-Date) -ge $deadline) { $stop = $true }
    $tick++
    Start-Sleep -Milliseconds 900
  }

  foreach ($id in @($tree.Keys)) { Stop-Process -Id $id -Force }
  Start-Sleep -Seconds 2
  $events = Read-Sysmon $last
  $batch = @()
  foreach ($e in $events) {
    $d = Convert-Event $e
    if ($d -and $tree.ContainsKey([int]$d["ProcessId"])) { $batch += $d }
    if ($batch.Count -ge 40) { Send @{ op = "evs"; job = $job; list = $batch }; $batch = @() }
  }
  if ($batch.Count -gt 0) { Send @{ op = "evs"; job = $job; list = $batch } }
  foreach ($file in @($created.Keys)) {
    if (Test-Path -LiteralPath $file) {
      $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
      $size = (Get-Item -LiteralPath $file).Length
      Send @{ op = "drop"; job = $job; path = $file; sha256 = $hash; size = $size }
    }
  }
  Send @{ op = "done"; job = $job }
}

$seenProc = @{}
function Watch-Desktop {
  $desk = Join-Path ([Environment]::GetFolderPath("Desktop")) "ZenGuard"
  if (-not (Test-Path $desk)) { return }
  $prefix = $desk.TrimEnd('\') + '\'
  $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
  foreach ($p in $procs) {
    $procId = [int]$p.ProcessId
    if ($seenProc.ContainsKey($procId)) { continue }
    $seenProc[$procId] = $true
    $ext = [IO.Path]::GetExtension([string]$p.ExecutablePath).ToLower()
    if ($ext -notin ".exe", ".com", ".bat", ".cmd", ".ps1") { continue }
    $job = -join ((1..12) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
    $name = [IO.Path]::GetFileName([string]$p.ExecutablePath)
    Send @{ op = "local"; job = $job; pid = $procId; name = $name }
    Start-Sleep -Milliseconds 700
    Track-Existing $job $procId $name 60
    return
  }
}

function Track-Existing($job, $rootPid, $name, $duration) {
  $last = Last-Record
  $netPos = 0
  if (Test-Path $netLog) { $netPos = [Math]::Max(0, [long](Get-Item $netLog).Length - 200000) }
  $tree = @{ $rootPid = $true }
  $rootSeen = $false
  Send @{ op = "started"; job = $job; pid = $rootPid }
  $created = @{}
  $lastPorts = ""
  $deadline = (Get-Date).AddSeconds($duration)
  $tick = 0
  $stop = $false
  while (-not $stop) {
    $events = Read-Sysmon $last
    $batch = @()
    foreach ($e in $events) {
      $last = [long]$e.RecordId
      $d = Convert-Event $e
      if (-not $d) { continue }
      $procId = [int]$d["ProcessId"]
      if ($e.Id -eq 1) {
        $parent = [int]$d["ParentProcessId"]
        if ($tree.ContainsKey($parent)) { $tree[$procId] = $true }
        elseif ($procId -eq $rootPid -and -not $rootSeen) { $rootSeen = $true }
        else { $tree.Remove($procId); continue }
      } elseif (-not $tree.ContainsKey($procId)) { continue }
      if ($e.Id -eq 11) {
        $file = [string]$d["TargetFilename"]
        if ($execExt -contains [System.IO.Path]::GetExtension($file).ToLower()) { $created[$file] = $true }
      }
      $batch += $d
      if ($batch.Count -ge 40) { Send @{ op = "evs"; job = $job; list = $batch }; $batch = @() }
    }
    if ($batch.Count -gt 0) { Send @{ op = "evs"; job = $job; list = $batch } }
    $netItems = Read-NetLog ([ref]$netPos)
    if ($netItems.Count -gt 0) {
      $list = @()
      foreach ($n in $netItems) {
        if ($n.pid -and $tree.ContainsKey([int]$n.pid)) { $list += (To-Hash $n) }
      }
      if ($list.Count -gt 0) { Send @{ op = "net"; job = $job; list = $list } }
    }
    if ($tick % 3 -eq 0) {
      $rows = @(Port-Snapshot $tree)
      $sig = ($rows | ForEach-Object { "$($_.proto)$($_.lport)$($_.remote)$($_.rport)$($_.state)" }) -join "|"
      if ($sig -ne $lastPorts) { $lastPorts = $sig; Send @{ op = "ports"; job = $job; list = $rows } }
    }
    if ($tick % 5 -eq 0) { Send @{ op = "hello"; pid = $PID } }
    if ((Get-Date) -ge $deadline) { $stop = $true }
    $alive = Get-Process -Id $rootPid -ErrorAction SilentlyContinue
    if (-not $alive -and $tick -gt 8) { $stop = $true }
    $tick++
    Start-Sleep -Milliseconds 900
  }
  foreach ($id in @($tree.Keys)) { $seenProc[$id] = $true }
  Start-Sleep -Seconds 2
  $events = Read-Sysmon $last
  $batch = @()
  foreach ($e in $events) {
    $d = Convert-Event $e
    if ($d -and $tree.ContainsKey([int]$d["ProcessId"])) { $batch += $d }
    if ($batch.Count -ge 40) { Send @{ op = "evs"; job = $job; list = $batch }; $batch = @() }
  }
  if ($batch.Count -gt 0) { Send @{ op = "evs"; job = $job; list = $batch } }
  foreach ($file in @($created.Keys)) {
    if (Test-Path -LiteralPath $file) {
      $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
      $size = (Get-Item -LiteralPath $file).Length
      Send @{ op = "drop"; job = $job; path = $file; sha256 = $hash; size = $size }
    }
  }
  Send @{ op = "done"; job = $job }
}

Start-Services
Open-Port
$lastHello = [DateTime]::MinValue
while ($true) {
  if (((Get-Date) - $lastHello).TotalSeconds -ge 5) {
    Send @{ op = "hello"; pid = $PID; services = $servicesPid; ver = 3 }
    $lastHello = Get-Date
  }
  foreach ($m in (Read-Messages)) {
    if ($m.op -eq "run") { Run-Job $m; $lastHello = [DateTime]::MinValue }
    if ($m.op -eq "copy") { Copy-In $m; $lastHello = [DateTime]::MinValue }
    if ($m.op -eq "shutdown") { Stop-Computer -Force }
  }
  Watch-Desktop
  Start-Sleep -Milliseconds 500
}
