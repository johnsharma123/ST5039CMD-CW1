# capture_question_shots.ps1
# One genuine terminal screenshot per investigation question. Each opens a real
# Kali console, prints the command, runs it, waits for a sentinel confirming
# completion, then photographs the window.
#
# Usage: powershell -ExecutionPolicy Bypass -NoProfile -File capture_question_shots.ps1

$ErrorActionPreference = 'Continue'
$Base = Split-Path -Parent $MyInvocation.MyCommand.Path
$Out  = Join-Path $Base 'screenshots_q'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

# Reuse the capture engine from the main screenshot script.
$eng = Get-Content (Join-Path $Base 'capture_screenshots.ps1') -Raw
$head = $eng.Substring(0, $eng.IndexOf("Write-Host 'Capturing genuine"))
Invoke-Expression $head
$Out = Join-Path $Base 'screenshots_q'

$script:seq = 200

$Q = @(
  @('q_t1_01','Q1 - one process holding both input and credentials',      't1q1',  22),
  @('q_t1_02','Q2 - processes, not threads',                              't1q2',  26),
  @('q_t1_03','Q3 - risks when the drop is wrong',                        't1q3',  20),
  @('q_t1_04','Q4 - exchanging requests without exposing the secret',     't1q4',  22),
  @('q_t1_05','Q5 - UNIX socket versus a network socket',                 't1q5',  26),
  @('q_t1_06','Q6 - controlled sharing between processes',                't1q6',  20),
  @('q_t1_07','Q7 - relinquishing root irreversibly',                     't1q7',  20),
  @('q_t1_08','Q8 - observable indicators of a successful drop',          't1q8',  20),
  @('q_t1_09','Q9 - what a retained privilege buys an attacker',          't1q9',  22),
  @('q_t1_10','Q10 - clearing the secret from memory',                    't1q10', 18),
  @('q_t1_11','Q11 - why memset is unreliable',                           't1q11', 20),
  @('q_t1_12','Q12 - why explicit_bzero is not',                          't1q12', 18),
  @('q_t2_01','Q1 - process isolation over in-process containment',       't2q1',  20),
  @('q_t2_02','Q2 - the parent-child model',                              't2q2',  18),
  @('q_t2_03','Q3 - assumptions that change at execve',                   't2q3',  20),
  @('q_t2_04','Q4 - measuring CPU externally',                            't2q4',  18),
  @('q_t2_05','Q5 - enforcement independent of cooperation',              't2q5',  18),
  @('q_t2_06','Q6 - the role of signals',                                 't2q6',  20),
  @('q_t2_07','Q7 - why concurrency is required',                         't2q7',  22),
  @('q_t2_08','Q8 - races in shared monitoring state',                    't2q8',  18),
  @('q_t2_09','Q9 - atomics rather than volatile',                        't2q9',  24),
  @('q_t2_10','Q10 - timing channels and sampling gaps',                  't2q10', 18),
  @('q_t2_11','Q11 - why the limitations matter',                         't2q11', 20)
)

Write-Host 'Capturing one real screenshot per investigation question:'
Write-Host ''

foreach ($row in $Q) {
    $name  = $row[0]
    $title = 'root@kali: ' + $row[1]
    $scene = $row[2]
    $rows  = [int]$row[3]
    Capture $name "bash /root/cw1/q/$scene.sh" $rows 150 60 $title
}

Write-Host ''
$n = (Get-ChildItem $Out -Filter *.png | Measure-Object).Count
Write-Host "Done: $n question screenshots in $Out"
