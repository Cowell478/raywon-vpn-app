@echo off
setlocal
cd /d C:\vpn-saas || exit /b 1
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; Get-Service VPN-* | Format-Table Name,Status; Get-Content .\headscale\config.yaml | Where-Object {$_ -match '^\s*(server_url|listen_addr|base_domain|v4|v6):\s*[a-zA-Z0-9.:/-]+\s*$'}; Get-Content .\caddy\Caddyfile | Where-Object {$_ -match '^\s*([a-zA-Z0-9.-]+(:\d+)?\s*\{|reverse_proxy\s+(localhost|127\.0\.0\.1):\d+)\s*$'}; Get-Process -Name headscale,caddy,billing-api -ErrorAction SilentlyContinue | ForEach-Object { $n=$_.ProcessName; Get-NetTCPConnection -State Listen -OwningProcess $_.Id -ErrorAction SilentlyContinue | Select-Object @{n='App';e={$n}},LocalAddress,LocalPort } | Format-Table; Get-NetIPAddress -InterfaceIndex 12 -AddressFamily IPv4 | Format-Table IPAddress,PrefixLength; (Get-Item .\headscale\headscale.exe).VersionInfo | Format-Table FileVersion,ProductVersion"
pause
