# When gaming mode disconnects on Windows

## Collect the logs

Do this straight after a disconnect, **before** pressing Connect again or
restarting the app: the routing table is part of the evidence, and `sweep.log`
keeps only the last two 5 MB files.

1. Write down the time it dropped, whether the PC had slept or changed network,
   and what the Sweep window said.
2. Open PowerShell (Start menu, type `powershell`) and paste:

```powershell
$d = "$env:TEMP\sweep-diag"
Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
New-Item -ItemType Directory $d | Out-Null
Copy-Item "$env:LOCALAPPDATA\SweepVPN\*.log*" $d
route print -4 > "$d\routes.txt"
Get-NetAdapter -IncludeHidden | Format-Table Name,InterfaceDescription,Status,ifIndex -AutoSize | Out-File "$d\adapters.txt"
tasklist /fi "imagename eq usque*" > "$d\processes.txt"
curl.exe -s -m 10 https://www.cloudflare.com/cdn-cgi/trace > "$d\trace.txt"
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddDays(-2); Id=1,42,107,506,507,1074,6006,6008} -ErrorAction SilentlyContinue | Format-Table TimeCreated,Id,ProviderName -AutoSize | Out-File "$d\power-events.txt"
Compress-Archive -Force "$d\*" "$env:USERPROFILE\Desktop\sweep-diag.zip"
```

3. Send `sweep-diag.zip` from the Desktop. It contains your local and public IP
   addresses. It does not contain the WARP keys.

If you use a standard account and typed another account's password to allow
gaming mode, the logs are in that account's `AppData\Local\SweepVPN`.

## What ends or interrupts a session, and the line it leaves

All in `sweep.log` unless marked.

| What happened | Line to look for | What Sweep does |
|---|---|---|
| usque reported a session fault | `warp watching:` | waits 15 s |
| …and healed | `warp reconnected by itself` | nothing |
| …and did not | `warp restarting: no reconnect` | restarts after a backoff |
| …healed during the backoff | `reconnected during the restart wait` | **restarts anyway** (macOS too) |
| usque exited or was killed | `warp exited unexpectedly` | restarts in 2 s |
| usque did not come up in 30 s | `warp stalled` | restarts |
| WireGuard process ended | `warp: WireGuard ended` | moves to MASQUE |
| WireGuard quiet, still running | `usque: … wireguard` / `moving the WireGuard session` | retries WireGuard, never switches |
| second network hop changed | `Hop 2 changed` | usque reconnects |
| gave up (5 exits in 2 min, no setup, cannot launch) | `warp failed:` then `retrying WARP` | retries every 15 s |
| routes could not be applied (adapter missing after 30 s, `netsh`/`route` error) | `game routes:` | shows failed; traffic goes direct |
| no network or no administrator rights at Connect | `alert:` | does not connect |
| you disconnected | `gaming mode off: disconnect requested` | |
| tray Quit / window close / administrator relaunch | `quit:` then `sweep exiting` | stops |
| update | `update: stopping the session` | restarts the app; **gaming mode stays off until Connect** |
| Windows sign-out or shutdown | `sweep exiting` with no `quit:`/`update:` before it | stops |
| app crashed, or WebView2 gave up | `crash.log`; next start says `did not exit cleanly` | gone until reopened |
| app force-killed, or power lost | next start says `did not exit cleanly` | gone until reopened |

**Not logged:** Windows removing the tunnel's routes while everything keeps
running (sleep, a network change). Check `routes.txt`: while connected it must
show `0.0.0.0` and `128.0.0.0` with mask `128.0.0.0`.
