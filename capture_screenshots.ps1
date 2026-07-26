# capture_screenshots.ps1
# Genuine screen captures of a live Kali Linux (WSL2) console window.
#
# Each scenario opens a real terminal, displays a Kali prompt with the command
# that is about to run, actually runs it, waits for a sentinel file created by the
# shell on completion, and then photographs the window. Nothing is typeset: the
# images are pictures of the terminal as it appeared, command line included.
#
# Usage:  powershell -ExecutionPolicy Bypass -NoProfile -File capture_screenshots.ps1

$ErrorActionPreference = 'Continue'
$Base = Split-Path -Parent $MyInvocation.MyCommand.Path
$Out  = Join-Path $Base 'screenshots_real'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

Add-Type -AssemblyName System.Drawing

Add-Type @'
using System; using System.Text; using System.Runtime.InteropServices;
public class Shot {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
  [DllImport("user32.dll")] public static extern int  GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int t, uint f);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [StructLayout(LayoutKind.Sequential)] public struct R { public int L,T,Rt,B; }

  public static uint OwnerPid(IntPtr h) { uint pid; GetWindowThreadProcessId(h, out pid); return pid; }

  public static IntPtr ByTitle(string needle) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h,l) => {
      if (!IsWindowVisible(h)) return true;
      var sb = new StringBuilder(512); GetWindowText(h, sb, 512);
      if (sb.ToString().IndexOf(needle, StringComparison.Ordinal) >= 0) { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
'@

[void][Shot]::SetProcessDPIAware()

$ck = 'HKCU:\Console'
function SetC($n, $v) { New-ItemProperty -Path $ck -Name $n -Value $v -PropertyType DWord -Force | Out-Null }
SetC 'FontFamily'   54
SetC 'FontWeight'   400
SetC 'FontSize'     0x00130000
SetC 'ScreenColors' 0x0F
SetC 'CursorSize'   25
New-ItemProperty -Path $ck -Name 'FaceName' -Value 'Consolas' -PropertyType String -Force | Out-Null

$script:seq = 0

function Capture {
    param(
        [string]$Name,
        [string]$Script,                 # bash to run, may use the run() helper
        [int]$Rows = 30,
        [int]$Cols = 150,
        [int]$MaxWaitSec = 45,
        [string]$Title = 'root@kali'
    )

    $script:seq++
    $tag  = "$Title  [#$($script:seq)]"
    $done = "/tmp/cw1_done_$($script:seq)"

    $ws = ($Rows -shl 16) -bor $Cols
    SetC 'WindowSize'       $ws
    SetC 'ScreenBufferSize' $ws

    # source the prompt helper, run the scenario for real, drop a sentinel, then
    # leave an idle prompt on screen and wait to be photographed.
    # The sentinel is removed first: a stale file left by an earlier run would
    # otherwise satisfy the wait immediately and the window would be photographed
    # before the command had produced any output.
    & wsl.exe -d kali-linux -u root -- rm -f $done 2>$null | Out-Null

    $inner = "rm -f $done; clear; source /root/cw1/demo.sh; $Script; touch $done; idle_prompt; sleep 300"
    $cmdline = "title $tag & wsl.exe -d kali-linux -u root -- bash -lc " +
               [char]34 + $inner.Replace('"','\"') + [char]34

    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $cmdline -PassThru

    $h = [IntPtr]::Zero
    for ($i = 0; $i -lt 90 -and $h -eq [IntPtr]::Zero; $i++) {
        Start-Sleep -Milliseconds 150
        $h = [Shot]::ByTitle("[#$($script:seq)]")
    }
    if ($h -eq [IntPtr]::Zero) {
        Write-Host "  !! no window for $Name"; try { $p.Kill() } catch {}; return
    }

    [void][Shot]::ShowWindow($h, 5)
    [void][Shot]::SetWindowPos($h, [IntPtr]::Zero, 0, 0, 0, 0, 0x0043)
    [void][Shot]::SetForegroundWindow($h)

    $finished = $false
    for ($i = 0; $i -lt ($MaxWaitSec * 2); $i++) {
        Start-Sleep -Milliseconds 500
        & wsl.exe -d kali-linux -u root -- test -f $done 2>$null
        if ($LASTEXITCODE -eq 0) { $finished = $true; break }
    }
    Start-Sleep -Milliseconds 1100

    [void][Shot]::SetForegroundWindow($h)
    Start-Sleep -Milliseconds 500

    $r = New-Object Shot+R
    [void][Shot]::GetWindowRect($h, [ref]$r)
    $w = $r.Rt - $r.L; $t = $r.B - $r.T
    if ($w -le 10 -or $t -le 10) {
        Write-Host "  !! bad rect for $Name"; try { $p.Kill() } catch {}; return
    }

    $bmp = New-Object System.Drawing.Bitmap($w, $t)
    $g   = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    [void][Shot]::PrintWindow($h, $hdc, 2)
    $g.ReleaseHdc($hdc)

    $distinct = @{}
    for ($y = 10; $y -lt $t - 10; $y += 37) {
        for ($x = 10; $x -lt $w - 10; $x += 53) { $distinct[$bmp.GetPixel($x, $y).ToArgb()] = 1 }
    }
    if ($distinct.Count -lt 3) {
        $g.Dispose(); $bmp.Dispose()
        $bmp = New-Object System.Drawing.Bitmap($w, $t)
        $g   = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($r.L, $r.T, 0, 0, (New-Object System.Drawing.Size($w, $t)))
        $method = 'screen'
    } else { $method = 'printwindow' }

    $bmp.Save((Join-Path $Out "$Name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()

    $flag = if ($finished) { 'ok' } else { 'TIMEOUT' }
    Write-Host ("  {0,-32} {1,4}x{2,-4} {3,-12} {4}" -f "$Name.png", $w, $t, $method, $flag)

    # Close the window and everything behind it, so no terminal is left open.
    $ownerPid = [Shot]::OwnerPid($h)
    try { $p.Kill() } catch {}
    if ($ownerPid -gt 0) {
        try { Stop-Process -Id $ownerPid -Force -ErrorAction Stop } catch {}
    }
    & wsl.exe -d kali-linux -u root -- bash -lc "pkill -x sandbox 2>/dev/null; pkill -f 'backend --peer-exe' 2>/dev/null; rm -f $done" 2>$null | Out-Null

    # Confirm the window really is gone before starting the next scenario.
    for ($i = 0; $i -lt 20; $i++) {
        if ([Shot]::ByTitle("[#$($script:seq)]") -eq [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 200
    }
    Start-Sleep -Milliseconds 300
}

$C1 = 'cd /root/cw1/Task1'
$C2 = 'cd /root/cw1/Task2'
$PW = "'Str0ng!Passw0rd'"

Write-Host 'Capturing genuine terminal screenshots (prompt + command + output):'
Write-Host ''

# ------------------------------- Task 1 --------------------------------------
Capture 'shot01_t1_build' "$C1; make clean >/dev/null 2>&1; run 'make all'" 26 150 45 'root@kali: Task1 build'

Capture 'shot02_t1_provision' "$C1; run 'make setup'; run 'ls -l /etc/authsvc/authdb'; run 'id authsvc; id authclient'" 30 150 45 'root@kali: Task1 provisioning'

Capture 'shot03_t1_drop' "$C1; run './frontend --user alice --pass $PW 2>&1 | head -17'" 26 150 45 'root@kali: Task1 privilege drop'

Capture 'shot04_t1_verdict' "$C1; run './frontend --user alice --pass $PW 2>&1 | tail -14'" 24 150 45 'root@kali: Task1 verdict'

Capture 'shot05_t1_wrongpass' "$C1; run './frontend --user alice --pass ''wrong-guess'' 2>&1 | tail -9'" 20 150 45 'root@kali: Task1 wrong password'

Capture 'shot06_t1_opcode' "$C1; run './frontend --user alice --pass $PW --hostile-opcode 2>&1 | tail -10'" 20 150 45 'root@kali: Task1 bad opcode'

Capture 'shot07_t1_magic' "$C1; run './frontend --user alice --pass $PW --hostile-magic 2>&1 | tail -10'" 20 150 45 'root@kali: Task1 bad framing'

Capture 'shot08_t1_atk_root' "bash /root/cw1/scenes/t1_atk_root.sh" 26 150 45 'root@kali: Task1 attacker as root'

Capture 'shot09_t1_atk_client' "bash /root/cw1/scenes/t1_atk_client.sh" 26 150 45 'root@kali: Task1 attacker as authclient'

Capture 'shot10_t1_atk_user' "bash /root/cw1/scenes/t1_atk_user.sh" 28 150 45 'root@kali: Task1 attacker as ordinary user'

Capture 'shot11_t1_strace' "bash /root/cw1/scenes/t1_strace.sh" 20 150 45 'root@kali: Task1 strace of the drop'

Capture 'shot12_t1_proc' "bash /root/cw1/show_proc_evidence.sh" 26 150 45 'root@kali: Task1 /proc verification'

Capture 'shot13_t1_disasm' "bash /root/cw1/scenes/t1_disasm.sh" 28 150 45 'root@kali: Task1 objdump wipe evidence'

# ------------------------------- Task 2 --------------------------------------
Capture 'shot14_t2_build' "$C2; make clean >/dev/null 2>&1; run 'make all'" 26 150 45 'root@kali: Task2 build'

Capture 'shot15_t2_benign' "$C2; run './sandbox --wall 5 --cpu 2 -- ./test_binaries/benign 2>&1 | tail -21'" 28 150 45 'root@kali: Task2 benign control case'

Capture 'shot16_t2_cpuhog' "$C2; run './sandbox --wall 10 --cpu 1 -- ./test_binaries/cpu_hog 2>&1 | tail -20'" 27 150 45 'root@kali: Task2 CPU budget'

Capture 'shot17_t2_sigignorer' "$C2; run './sandbox --wall 2 --cpu 5 --grace 600 -- ./test_binaries/sig_ignorer 2>&1 | tail -22'" 29 150 45 'root@kali: Task2 SIGKILL escalation'

Capture 'shot18_t2_memhog' "$C2; run './sandbox --wall 10 --cpu 10 --rss 32768 -- ./test_binaries/mem_hog 2>&1 | tail -18'" 25 150 45 'root@kali: Task2 memory ceiling'

Capture 'shot19_t2_forkbomber' "bash /root/cw1/scenes/t2_forkbomber.sh" 27 150 45 'root@kali: Task2 process group kill'

Capture 'shot20_t2_exfil_root' "$C2; run './sandbox --wall 3 --cpu 5 -- ./test_binaries/exfil_attempt 2>&1 | head -16'" 24 150 45 'root@kali: Task2 probe without privilege separation'

Capture 'shot21_t2_exfil_drop' "$C2; run './sandbox --wall 3 --cpu 5 --drop-user sandboxee -- ./test_binaries/exfil_attempt 2>&1 | head -16'" 24 150 45 'root@kali: Task2 probe with privilege separation'

Capture 'shot22_t2_race' "$C2; run './sandbox --race-demo'" 24 150 45 'root@kali: Task2 volatile vs atomic'

Capture 'shot23_t2_threads' "bash /root/cw1/show_threads.sh" 26 150 45 'root@kali: Task2 supervisor threads'

Write-Host ''
$n = (Get-ChildItem $Out -Filter *.png | Measure-Object).Count
Write-Host "Done: $n real screenshots in $Out"
