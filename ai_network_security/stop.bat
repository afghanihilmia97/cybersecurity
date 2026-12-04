@echo off
setlocal

powershell -NoProfile -Command ^
"$ports=@(8000,5173); foreach($port in $ports){ $pids=Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; foreach($procId in $pids){ if($procId){ Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue } } }"

powershell -NoProfile -Command ^
"$procs=Get-CimInstance Win32_Process -Filter 'Name=''python.exe'' OR Name=''py.exe'' OR Name=''node.exe''' -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*agent.main*' -or $_.CommandLine -like '*uvicorn backend.main*' -or $_.CommandLine -like '*ai_network_security*vite*' }; foreach($p in $procs){ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }"

echo Agent, API, dan dashboard lokal telah dihentikan.
pause
