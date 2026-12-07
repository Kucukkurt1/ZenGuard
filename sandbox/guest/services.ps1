$ErrorActionPreference = "SilentlyContinue"
$root = "C:\ZenGuard"
$netLog = Join-Path $root "net.jsonl"
$tcpPorts = @(80, 443, 8080, 8443, 21, 25, 587, 4444, 1337, 6667, 3389, 5555)

$common = {
  param($netLog)
  function Write-Net($entry) {
    $entry["now"] = [DateTime]::UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff")
    $line = (ConvertTo-Json -InputObject $entry -Compress -Depth 4) + "`n"
    for ($i = 0; $i -lt 20; $i++) {
      try { [System.IO.File]::AppendAllText($netLog, $line); return } catch { Start-Sleep -Milliseconds 25 }
    }
  }
  function Guest-Ip {
    $ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "10.0.2.*" } | Select-Object -First 1
    if ($ip) { return $ip.IPAddress } else { return "10.0.2.15" }
  }
  function Owner($remote) {
    try {
      $parts = $remote.ToString().Split(":")
      $sport = [int]$parts[$parts.Length - 1]
      $c = Get-NetTCPConnection -LocalPort $sport | Select-Object -First 1
      if ($c) {
        $p = Get-Process -Id $c.OwningProcess
        return @{ pid = $c.OwningProcess; image = ($p.ProcessName + ".exe") }
      }
    } catch {}
    return @{ pid = $null; image = "?" }
  }
}

$dns = {
  param($netLog, $common)
  . ([scriptblock]::Create($common.ToString())) $netLog
  $answerIp = Guest-Ip
  $udp = New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse("127.0.0.1")), 53)
  while ($true) {
    try {
      $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
      $q = $udp.Receive([ref]$ep)
      if ($q.Length -lt 17) { continue }
      $i = 12
      $labels = @()
      while ($q[$i] -ne 0 -and $i -lt $q.Length) {
        $len = $q[$i]
        $labels += [System.Text.Encoding]::ASCII.GetString($q, $i + 1, $len)
        $i += $len + 1
      }
      $name = $labels -join "."
      $qtype = $q[$i + 1] * 256 + $q[$i + 2]
      $qend = $i + 5
      $isA = ($qtype -eq 1)
      $resp = New-Object System.Collections.Generic.List[byte]
      $resp.Add($q[0]); $resp.Add($q[1])
      $resp.AddRange([byte[]](0x81, 0x80, 0, 1, 0, $(if ($isA) { 1 } else { 0 }), 0, 0, 0, 0))
      for ($k = 12; $k -lt $qend; $k++) { $resp.Add($q[$k]) }
      if ($isA) {
        $resp.AddRange([byte[]](0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4))
        $resp.AddRange([System.Net.IPAddress]::Parse($answerIp).GetAddressBytes())
      }
      $bytes = $resp.ToArray()
      [void]$udp.Send($bytes, $bytes.Length, $ep)
      if ($name -and $name -notlike "*.local" -and $name -ne "wpad") {
        $ownerPid = $null
        $image = "?"
        $endpoint = Get-NetUDPEndpoint -LocalPort $ep.Port | Select-Object -First 1
        if ($endpoint) {
          $ownerPid = $endpoint.OwningProcess
          $image = (Get-Process -Id $ownerPid).ProcessName + ".exe"
        }
        Write-Net @{ kind = "dns"; name = $name; qtype = $qtype; answer = $(if ($isA) { $answerIp } else { "" }); pid = $ownerPid; image = $image }
      }
    } catch {
      Start-Sleep -Milliseconds 50
    }
  }
}

$tcp = {
  param($netLog, $common, $port)
  . ([scriptblock]::Create($common.ToString())) $netLog
  $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Any), $port
  try { $listener.Start() } catch { return }
  while ($true) {
    try {
      $client = $listener.AcceptTcpClient()
      $remote = $client.Client.RemoteEndPoint
      $owner = Owner $remote
      $stream = $client.GetStream()
      $stream.ReadTimeout = 3000
      $buf = New-Object byte[] 16384
      $n = 0
      try { $n = $stream.Read($buf, 0, $buf.Length) } catch {}
      $entry = @{ kind = "tcp"; port = $port; from = $remote.ToString(); bytes = $n; pid = $owner.pid; image = $owner.image }
      if ($n -gt 0) {
        $text = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
        if ($text -match "^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]") {
          $entry["kind"] = "http"
          $entry["method"] = $Matches[1]
          $entry["path"] = $Matches[2]
          if ($text -match "(?im)^Host:\s*(.+?)\s*$") { $entry["host"] = $Matches[1] }
          if ($text -match "(?im)^User-Agent:\s*(.+?)\s*$") { $entry["ua"] = $Matches[1] }
          $body = [System.Text.Encoding]::ASCII.GetBytes("<html><body>OK</body></html>")
          $head = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nServer: Apache`r`nContent-Type: text/html`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
          $stream.Write($head, 0, $head.Length)
          $stream.Write($body, 0, $body.Length)
        } elseif ($buf[0] -eq 0x16 -and $n -gt 43) {
          $entry["kind"] = "tls"
          try {
            $p = 43
            $p += 1 + $buf[$p]
            $p += 2 + ($buf[$p] * 256 + $buf[$p + 1])
            $p += 1 + $buf[$p]
            $extEnd = $p + 2 + ($buf[$p] * 256 + $buf[$p + 1])
            $p += 2
            while ($p + 4 -le $extEnd -and $p + 4 -le $n) {
              $type = $buf[$p] * 256 + $buf[$p + 1]
              $len = $buf[$p + 2] * 256 + $buf[$p + 3]
              if ($type -eq 0) {
                $nameLen = $buf[$p + 7] * 256 + $buf[$p + 8]
                $entry["sni"] = [System.Text.Encoding]::ASCII.GetString($buf, $p + 9, $nameLen)
                break
              }
              $p += 4 + $len
            }
          } catch {}
        } else {
          $clean = ($text.ToCharArray() | ForEach-Object { if ([int]$_ -ge 32 -and [int]$_ -lt 127) { $_ } else { "." } }) -join ""
          if ($clean.Length -gt 160) { $clean = $clean.Substring(0, 160) }
          $entry["preview"] = $clean
          if ($port -eq 21) {
            $banner = [System.Text.Encoding]::ASCII.GetBytes("220 FTP ready`r`n")
            $stream.Write($banner, 0, $banner.Length)
          } elseif ($port -in 25, 587) {
            $banner = [System.Text.Encoding]::ASCII.GetBytes("220 mail ESMTP`r`n")
            $stream.Write($banner, 0, $banner.Length)
          }
        }
      }
      Write-Net $entry
      $client.Close()
    } catch {
      Start-Sleep -Milliseconds 50
    }
  }
}

$pool = [runspacefactory]::CreateRunspacePool(1, $tcpPorts.Count + 2)
$pool.Open()
$handles = @()
$ps = [powershell]::Create()
$ps.RunspacePool = $pool
[void]$ps.AddScript($dns).AddArgument($netLog).AddArgument($common)
$handles += @{ ps = $ps; h = $ps.BeginInvoke() }
foreach ($p in $tcpPorts) {
  $ps = [powershell]::Create()
  $ps.RunspacePool = $pool
  [void]$ps.AddScript($tcp).AddArgument($netLog).AddArgument($common).AddArgument($p)
  $handles += @{ ps = $ps; h = $ps.BeginInvoke() }
}
while ($true) { Start-Sleep -Seconds 30 }
