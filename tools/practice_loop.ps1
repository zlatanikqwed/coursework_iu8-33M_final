# Practice-arena memory loop: run the agent with the newest practice memory, rebuild the
# memory from every practice run and print what the exploration changed.
# Practice trajectories carry Q and E, so no run-page PDFs are needed.
#
#   powershell -ExecutionPolicy Bypass -File tools\practice_loop.ps1 -Rounds 3 -Explore
#
# -Explore turns on report exploration (needs LLM_ALT_* in .env for the proposer).
param([int]$Rounds = 1, [switch]$Explore)

$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
New-Item -ItemType Directory -Force -Path data\kb\practice | Out-Null

function Get-Latest {
    $versions = @(Get-ChildItem data\kb\practice\kb_practice_v*.json -ErrorAction SilentlyContinue)
    if ($versions.Count -eq 0) { return Get-Item data\kb\kb_practice.json }
    return $versions | Sort-Object { [int](($_.BaseName) -replace '\D', '') } | Select-Object -Last 1
}

for ($i = 1; $i -le $Rounds; $i++) {
    $kb = Get-Latest
    $n = [int](($kb.BaseName) -replace '\D', '')
    $dir = "runs\practice_" + (Get-Date -Format "MMdd_HHmm")
    Write-Host "=== round $i of $Rounds : $($kb.Name) -> $dir" -ForegroundColor Cyan

    $env:SCENARIO_RUNTIME_ARENA = "practice"
    $env:BLUESEC_AGENT_KB_FILE = $kb.FullName
    $env:BLUESEC_AGENT_REPORT_POLICY = "data\kb\report_policy_practice.json"
    $env:BLUESEC_AGENT_KB_EXPLORE = if ($Explore) { "true" } else { "false" }
    $env:BLUESEC_AGENT_KB_BENIGN_EXPLORE = if ($Explore) { "true" } else { "false" }
    $env:BLUESEC_AGENT_KB_PROPOSER = if ($Explore) { "alt" } else { "off" }
    $env:BLUESEC_AGENT_JUDGE_MODE = "off"
    $env:BLUESEC_AGENT_TRAJECTORY_DIR = $dir
    uv run bluesec-agent --arena practice

    $next = "data\kb\practice\kb_practice_v" + ($n + 1) + ".json"
    uv run python tools/build_memory.py "runs\practice_*" "data\runs\*" --practice --census 0 --out $next
    uv run python tools/explore_journal.py $dir --practice --kb $kb.FullName
}
