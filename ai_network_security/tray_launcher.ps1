Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = if (Test-Path "$env:LOCALAPPDATA\Python\bin\python.exe") { "$env:LOCALAPPDATA\Python\bin\python.exe" } else { "python" }

$apiProc = Start-Process -FilePath $py -ArgumentList "-m uvicorn backend.main:app --host 127.0.0.1 --port 8000" -WorkingDirectory $root -WindowStyle Hidden -PassThru
$uiProc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm run dev -- --host 127.0.0.1 --port 5173" -WorkingDirectory (Join-Path $root "frontend") -WindowStyle Hidden -PassThru
$agentProc = Start-Process -FilePath $py -ArgumentList "-m agent.main --interval 30 --api-url http://127.0.0.1:8000" -WorkingDirectory $root -WindowStyle Hidden -PassThru

$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = [System.Drawing.SystemIcons]::Shield
$tray.Text = "AI Network Security (Aktif)"
$tray.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$openItem = $menu.Items.Add("Buka Dashboard (127.0.0.1:5173)")
$openItem.Add_Click({ Start-Process "http://127.0.0.1:5173/" })

$scanItem = $menu.Items.Add("Pindai Jaringan Sekarang")
$scanItem.Add_Click({
    try {
        Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/network/scan-now" -TimeoutSec 20 | Out-Null
        $tray.ShowBalloonTip(4000, "AI Network Security", "Pemindaian jaringan selesai.", "Info")
    } catch {
        $tray.ShowBalloonTip(4000, "AI Network Security", "Gagal memindai jaringan.", "Warning")
    }
})

$exitItem = $menu.Items.Add("Hentikan Semua & Keluar")
$exitItem.Add_Click({
    foreach ($p in @($agentProc, $apiProc, $uiProc)) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    $tray.Visible = $false
    $tray.Dispose()
    [System.Windows.Forms.Application]::Exit()
})

$tray.ContextMenuStrip = $menu
$tray.Add_DoubleClick({ Start-Process "http://127.0.0.1:5173/" })
$tray.ShowBalloonTip(5000, "AI Network Security", "Berjalan di System Tray. Klik dua kali ikon untuk membuka dashboard.", "Info")

[System.Windows.Forms.Application]::Run()
