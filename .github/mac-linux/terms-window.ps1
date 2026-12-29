param([Parameter(Mandatory)][string]$Program, [Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Screen {
    [StructLayout(LayoutKind.Sequential)] public struct Area { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string kind, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string kind, string title);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr window);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr window);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Area area);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint what, uint x, uint y, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint what, UIntPtr extra);
}
'@
$null = [Screen]::SetProcessDPIAware()
$none = [IntPtr]::Zero
$failed = 0
Remove-Item Env:CI -ErrorAction SilentlyContinue
$env:ARKGUARD_HOME = Join-Path $Folder 'home'
$project = Join-Path $Folder 'project'
$null = New-Item -ItemType Directory -Force $env:ARKGUARD_HOME, $project

function Test-Fact([string]$What, [bool]$Right) {
    "$(if ($Right) { 'ok  ' } else { 'FAIL' }) $What"
    if (-not $Right) { $script:failed += 1 }
}
function Wait-For([scriptblock]$Ready, [int]$Seconds = 20) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        if (& $Ready) { return $true }
        Start-Sleep -Milliseconds 100
    }
    return $false
}
function Find-Window([string]$Title) {
    $null = Wait-For { $w = [Screen]::FindWindowW([NullString]::Value, $Title); $w -ne $none -and [Screen]::IsWindowVisible($w) }
    [Screen]::FindWindowW([NullString]::Value, $Title)
}
function Find-Part([IntPtr]$Window, [string]$Kind, $Text) {
    [Screen]::FindWindowExW($Window, $none, $Kind, $(if ($Text) { $Text } else { [NullString]::Value }))
}
function Push-Mouse([IntPtr]$Part) {
    $area = New-Object Screen+Area
    $null = [Screen]::GetWindowRect($Part, [ref]$area)
    $null = [Screen]::SetCursorPos([int](($area.Left + $area.Right) / 2), [int](($area.Top + $area.Bottom) / 2))
    Start-Sleep -Milliseconds 200
    [Screen]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [Screen]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}
function Push-Key([byte]$Key) {
    [Screen]::keybd_event($Key, 0, 1, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 40
    [Screen]::keybd_event($Key, 0, 3, [UIntPtr]::Zero)
}
function Start-Setup([string]$Name) {
    $answer = Join-Path $Folder "$Name.json"
    $process = Start-Process -FilePath $Program -ArgumentList 'setup', '--json' -PassThru -NoNewWindow -RedirectStandardOutput $answer -RedirectStandardError "$answer.err"
    $null = $process.Handle
    @{ Process = $process; Answer = $answer }
}
function Read-End($Run) {
    $ended = $Run.Process.WaitForExit(20000)
    if (-not $ended) { $Run.Process.Kill() }
    @{ Ended = $ended; Code = $Run.Process.ExitCode; Body = (Get-Content -Raw $Run.Answer -ErrorAction SilentlyContinue) }
}
function Read-Snapshots {
    $body = & $Program snapshot list --workspace $project --json 2>$null
    @{ Code = $LASTEXITCODE; Body = ($body -join "`n") }
}

"signed in: $([Environment]::UserInteractive) · session $([Diagnostics.Process]::GetCurrentProcess().SessionId) · $(& $Program --version | Select-Object -First 1)"

'== Not now accepts nothing'
$run = Start-Setup 'not-now'
$window = Find-Window 'ArkadianGuard Terms of Use'
Test-Fact 'the terms window is on the screen' ($window -ne $none)
if ($window -eq $none) { $end = Read-End $run; "exit $($end.Code): $($end.Body)"; Get-Content "$($run.Answer).err" -ErrorAction SilentlyContinue; exit 1 }
$accept = Find-Part $window 'Button' 'Accept'
Test-Fact 'Accept is off before the text was read' ($accept -ne $none -and -not [Screen]::IsWindowEnabled($accept))
Push-Mouse $accept
Start-Sleep -Milliseconds 700
Test-Fact 'a click on Accept while it is off does nothing' ([Screen]::IsWindow($window) -and -not $run.Process.HasExited)
Push-Mouse (Find-Part $window 'Button' 'Not now')
$end = Read-End $run
Test-Fact "Not now ends the program with exit 77 (was $($end.Code))" ($end.Ended -and $end.Code -eq 77)
Test-Fact 'the answer is a refusal about the terms' ($end.Body -match '"kind":\s*"terms"')
$list = Read-Snapshots
Test-Fact 'a command still refuses to work' ($list.Code -eq 77 -and $list.Body -match '"kind":\s*"terms"')

'== Accept after reading to the end'
$run = Start-Setup 'accept'
$window = Find-Window 'ArkadianGuard Terms of Use'
$accept = Find-Part $window 'Button' 'Accept'
$text = Find-Part $window 'Edit' $null
Test-Fact 'the window is in front' (Wait-For { [Screen]::GetForegroundWindow() -eq $window } 5)
Test-Fact 'Accept is off again' (-not [Screen]::IsWindowEnabled($accept))
Push-Mouse $text
for ($page = 0; $page -lt 400 -and -not [Screen]::IsWindowEnabled($accept); $page += 1) {
    Push-Key 0x22
    Start-Sleep -Milliseconds 40
}
Test-Fact "Accept turns on at the end of the text, after $page pages" ([Screen]::IsWindowEnabled($accept) -and $page -gt 3)
Push-Mouse $accept
Start-Sleep -Milliseconds 1500
Test-Fact 'a click in the moment Accept turns on is not taken' ([Screen]::IsWindow($window) -and -not $run.Process.HasExited)
Push-Mouse $accept
Test-Fact 'the terms window closes' (Wait-For { -not [Screen]::IsWindow($window) } 10)
$ready = Find-Window 'ArkadianGuard is ready'
Test-Fact 'the last window says that it is ready' ($ready -ne $none)
if ($ready -ne $none) { Push-Mouse (Find-Part $ready 'Button' 'Close') }
$end = Read-End $run
Test-Fact "the program ends with exit 0 (was $($end.Code))" ($end.Ended -and $end.Code -eq 0)
Test-Fact 'the answer says that the terms were accepted now' ($end.Body -match '"terms":\s*"done-now"')
$list = Read-Snapshots
Test-Fact "a command works now (exit $($list.Code))" ($list.Code -eq 0 -and $list.Body -match '"snapshots"')

'== The terms are asked once'
$run = Start-Setup 'again'
$ready = Find-Window 'ArkadianGuard is ready'
Test-Fact 'no terms window comes again' ([Screen]::FindWindowW([NullString]::Value, 'ArkadianGuard Terms of Use') -eq $none)
if ($ready -ne $none) { Push-Mouse (Find-Part $ready 'Button' 'Close') }
$end = Read-End $run
Test-Fact 'the answer says that they were accepted before' ($end.Code -eq 0 -and $end.Body -match '"terms":\s*"done-before"')

"$failed failed"
exit ([Math]::Min($failed, 1))
