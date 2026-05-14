param(
    [string]$ExePath = "$PSScriptRoot\..\Project1\x64\Debug\Project1.exe",
    [string]$DebugTargetPath = "$env:WINDIR\System32\notepad.exe",
    [int]$Port = 9878
)

$ErrorActionPreference = "Stop"

function Invoke-LdtMcp {
    param(
        [hashtable]$Body,
        [int]$TimeoutMs = 10000
    )

    $json = $Body | ConvertTo-Json -Depth 12 -Compress
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.ReceiveTimeout = $TimeoutMs
    $client.SendTimeout = $TimeoutMs
    $client.Connect("127.0.0.1", $Port)
    try {
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json + "`n")
        $stream.Write($bytes, 0, $bytes.Length)

        $buffer = New-Object byte[] 65536
        $memory = [System.IO.MemoryStream]::new()
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $memory.Write($buffer, 0, $read)
        }
        $response = [System.Text.Encoding]::UTF8.GetString($memory.ToArray())
        return $response | ConvertFrom-Json
    }
    finally {
        $client.Close()
    }
}

function Invoke-LdtTool {
    param(
        [int]$Id,
        [string]$Name,
        [hashtable]$Arguments = @{},
        [int]$TimeoutMs = 10000
    )

    return Invoke-LdtMcp @{
        jsonrpc = "2.0"
        id = $Id
        method = "tools/call"
        params = @{
            name = $Name
            arguments = $Arguments
        }
    } -TimeoutMs $TimeoutMs
}

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Wait-McpPort {
    param([int]$TimeoutSeconds = 10)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $client.Connect("127.0.0.1", $Port)
            $client.Close()
            return
        }
        catch {
            $client.Close()
            Start-Sleep -Milliseconds 250
        }
    } while ((Get-Date) -lt $deadline)

    throw "MCP server did not open port $Port"
}

function Wait-DebugStatus {
    param(
        [int]$ExpectedPid,
        [bool]$RequirePaused,
        [int]$TimeoutSeconds = 8
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $status = Invoke-LdtTool -Id 8 -Name "debug.status"
        $content = $status.result.structuredContent
        if ([int]$content.pid -eq $ExpectedPid -and [bool]$content.running) {
            if (-not $RequirePaused -or ([bool]$content.paused -and [string]$content.current_ip -ne "0x0")) {
                return $content
            }
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)

    throw "debug.status did not reach the expected state"
}

function Wait-DebugPauseAfterStep {
    param(
        [string]$PreviousIp,
        [int]$PreviousEventCount,
        [int]$TimeoutSeconds = 8
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $status = Invoke-LdtTool -Id 30 -Name "debug.status"
        $content = $status.result.structuredContent
        if ([bool]$content.running -and [bool]$content.paused -and [string]$content.current_ip -ne "0x0") {
            $events = Invoke-LdtTool -Id 51 -Name "debug.events"
            $eventRows = @($events.result.structuredContent.events)
            $newEvents = @($eventRows | Select-Object -Skip $PreviousEventCount)
            $singleStep = $newEvents | Where-Object { ([string]$_).Contains("SINGLE_STEP") } | Select-Object -First 1
            if ($null -ne $singleStep) {
                return $content
            }
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)

    throw "debug.status did not report a paused SINGLE_STEP after step from $PreviousIp"
}

$resolvedExe = Resolve-Path $ExePath
$toolProcess = Start-Process -FilePath $resolvedExe -ArgumentList "--mcp-port $Port --mcp-allow-mutations" -PassThru -WindowStyle Hidden
Wait-McpPort

try {
    $tools = Invoke-LdtMcp @{
        jsonrpc = "2.0"
        id = 1
        method = "tools/list"
    }
    $toolNames = @($tools.result.tools | ForEach-Object { $_.name })
    Assert-True ($toolNames -contains "window.list") "tools/list missing window.list"
    Assert-True ($toolNames -contains "memory.write") "tools/list missing memory.write"
    Assert-True ($toolNames -contains "debug.status") "tools/list missing debug.status"
    Assert-True ($toolNames -contains "debug.events") "tools/list missing debug.events"

    $windows = Invoke-LdtTool -Id 2 -Name "window.list"
    Assert-True ($windows.result.structuredContent.windows.Count -gt 0) "window.list returned no windows"
    Assert-True ($null -ne $windows.result.structuredContent.windows[0].child) "window.list missing child field"

    $targetPid = $toolProcess.Id
    $toolWindows = Invoke-LdtTool -Id 26 -Name "window.list" -Arguments @{
        pid = $targetPid
    }
    $toolTopWindows = @($toolWindows.result.structuredContent.windows | Where-Object { -not [bool]$_.child })
    Assert-True ($toolTopWindows.Count -gt 0) "window.list did not return a top-level HWND for the tool process"
    $toolHwnd = [string]$toolTopWindows[0].hwnd
    $originalTitle = [string]$toolTopWindows[0].title
    $smokeTitle = "Light Debug Tool Smoke {0}" -f ([guid]::NewGuid().ToString("N"))

    $setTitle = Invoke-LdtTool -Id 27 -Name "window.set_title" -Arguments @{
        hwnd = $toolHwnd
        title = $smokeTitle
    }
    Assert-True ([bool]$setTitle.result.structuredContent.ok) "window.set_title failed"

    $renamedWindows = Invoke-LdtTool -Id 28 -Name "window.list" -Arguments @{
        pid = $targetPid
    }
    $renamedWindow = @($renamedWindows.result.structuredContent.windows | Where-Object { [string]$_.hwnd -eq $toolHwnd }) | Select-Object -First 1
    Assert-True ($null -ne $renamedWindow) "window.list did not return the renamed HWND"
    Assert-True ([string]$renamedWindow.title -eq $smokeTitle) "window.set_title did not update the HWND title"

    $restoreTitle = Invoke-LdtTool -Id 29 -Name "window.set_title" -Arguments @{
        hwnd = $toolHwnd
        title = $originalTitle
    }
    Assert-True ([bool]$restoreTitle.result.structuredContent.ok) "window.set_title restore failed"

    $alloc = Invoke-LdtTool -Id 3 -Name "memory.alloc" -Arguments @{
        pid = $targetPid
        size = 16
        protect = "RW"
    }
    $address = [string]$alloc.result.structuredContent.address
    Assert-True ($address.Length -gt 0) "memory.alloc did not return an address"

    $testPattern = "4C 44 54 21 A7 B8 C9 DA 10 32 54 76 98 BA DC FE"
    $write = Invoke-LdtTool -Id 4 -Name "memory.write" -Arguments @{
        pid = $targetPid
        address = $address
        bytes = $testPattern
    }
    Assert-True ([bool]$write.result.structuredContent.ok) "memory.write failed"

    $read = Invoke-LdtTool -Id 5 -Name "memory.read" -Arguments @{
        pid = $targetPid
        address = $address
        size = 16
    }
    Assert-True ([string]$read.result.structuredContent.bytes -eq $testPattern) "memory.read did not match written bytes"

    $attach = Invoke-LdtTool -Id 18 -Name "process.attach" -Arguments @{
        pid = $targetPid
    }
    Assert-True ([bool]$attach.result.structuredContent.ok) "process.attach failed"

    $toolIsX64 = $resolvedExe.Path -match "\\x64\\"
    $injectDllPath = if ($toolIsX64) {
        Join-Path $env:WINDIR "System32\version.dll"
    } else {
        Join-Path $env:WINDIR "SysWOW64\version.dll"
    }
    Assert-True (Test-Path -LiteralPath $injectDllPath) "debug.inject_dll fixture DLL was not found"
    $inject = Invoke-LdtTool -Id 57 -Name "debug.inject_dll" -Arguments @{
        pid = $targetPid
        path = $injectDllPath
    } -TimeoutMs 20000
    Assert-True ([bool]$inject.result.structuredContent.ok) "debug.inject_dll failed"
    Assert-True ([int64]$inject.result.structuredContent.exit_code -ne 0) "debug.inject_dll returned a null LoadLibrary handle"

    $modules = Invoke-LdtTool -Id 31 -Name "module.list" -Arguments @{
        pid = $targetPid
    }
    $moduleRows = @($modules.result.structuredContent.modules)
    Assert-True ($moduleRows.Count -gt 0) "module.list returned no modules"
    $toolModule = $moduleRows | Where-Object { [string]$_.name -eq (Split-Path $resolvedExe -Leaf) } | Select-Object -First 1
    if ($null -eq $toolModule) {
        $toolModule = $moduleRows[0]
    }
    Assert-True ([string]$toolModule.base -ne "") "module.list returned a module without base"

    $imports = Invoke-LdtTool -Id 32 -Name "module.imports" -Arguments @{
        pid = $targetPid
        base = [string]$toolModule.base
    }
    Assert-True ([int]$imports.result.structuredContent.count -ge 0) "module.imports did not return a count"

    $exports = Invoke-LdtTool -Id 33 -Name "module.exports" -Arguments @{
        pid = $targetPid
        base = [string]$toolModule.base
    }
    Assert-True ([int]$exports.result.structuredContent.count -ge 0) "module.exports did not return a count"

    $threads = Invoke-LdtTool -Id 34 -Name "thread.list" -Arguments @{
        pid = $targetPid
    }
    $threadRows = @($threads.result.structuredContent.threads)
    Assert-True ($threadRows.Count -gt 0) "thread.list returned no threads"

    $selfThread = $threadRows | Where-Object { [int]$_.tid -ne [System.AppDomain]::GetCurrentThreadId() } | Select-Object -First 1
    if ($null -eq $selfThread) {
        $selfThread = $threadRows[0]
    }
    $threadContext = Invoke-LdtTool -Id 35 -Name "thread.context" -Arguments @{
        pid = $targetPid
        tid = [int]$selfThread.tid
    }
    Assert-True ([string]$threadContext.result.structuredContent.ip -ne "0x0") "thread.context did not report an IP"

    $structure = Invoke-LdtTool -Id 36 -Name "memory.structure" -Arguments @{
        pid = $targetPid
        address = $address
        size = 16
        stride = 8
    }
    Assert-True ([int]$structure.result.structuredContent.count -ge 2) "memory.structure returned too few rows"

    $pointerScan = Invoke-LdtTool -Id 37 -Name "memory.pointer_scan" -Arguments @{
        pid = $targetPid
        target = $address
        max_results = 128
    } -TimeoutMs 60000
    Assert-True ([int]$pointerScan.result.structuredContent.count -ge 0) "memory.pointer_scan did not return a count"

    $watchAdd = Invoke-LdtTool -Id 19 -Name "watch.add" -Arguments @{
        address = $address
        size = 16
    }
    Assert-True ([bool]$watchAdd.result.structuredContent.ok) "watch.add failed"

    $watchPattern = "11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 00"
    $watchWrite = Invoke-LdtTool -Id 20 -Name "watch.write" -Arguments @{
        address = $address
        bytes = $watchPattern
    }
    Assert-True ([int]$watchWrite.result.structuredContent.written -eq 16) "watch.write failed"

    $watchRefresh = Invoke-LdtTool -Id 21 -Name "watch.refresh"
    Assert-True ([bool]$watchRefresh.result.structuredContent.ok) "watch.refresh failed"

    $watchList = Invoke-LdtTool -Id 22 -Name "watch.list"
    $watchRows = @($watchList.result.structuredContent.watch)
    Assert-True ($watchRows.Count -ge 1) "watch.list returned no entries"
    Assert-True ([string]$watchRows[0].current -eq $watchPattern) "watch.list current value mismatch"

    $patches = Invoke-LdtTool -Id 23 -Name "patch.list"
    $patchRows = @($patches.result.structuredContent.patches)
    $watchPatch = $patchRows | Where-Object { [string]$_.address -eq $address -and [string]$_.new -eq $watchPattern } | Select-Object -Last 1
    Assert-True ($null -ne $watchPatch) "patch.list did not include watch.write patch"

    $revert = Invoke-LdtTool -Id 24 -Name "patch.revert" -Arguments @{
        index = [int]$watchPatch.index
    }
    Assert-True ([bool]$revert.result.structuredContent.ok) "patch.revert failed"

    $readAfterRevert = Invoke-LdtTool -Id 25 -Name "memory.read" -Arguments @{
        pid = $targetPid
        address = $address
        size = 16
    }
    Assert-True ([string]$readAfterRevert.result.structuredContent.bytes -eq $testPattern) "patch.revert did not restore previous bytes"

    $scan = Invoke-LdtTool -Id 11 -Name "memory.scan.start" -Arguments @{
        pid = $targetPid
        type = "aob"
        value = $testPattern
        start = $address
        size = 16
    }
    $scanHits = @($scan.result.structuredContent.results)
    Assert-True ($scanHits -contains $address) "memory.scan.start did not find the allocated test pattern"

    $dumpPath = Join-Path $env:TEMP ("ldt-smoke-{0}.bin" -f ([guid]::NewGuid().ToString("N")))
    $dump = Invoke-LdtTool -Id 12 -Name "dump.region" -Arguments @{
        pid = $targetPid
        address = $address
        size = 16
        path = $dumpPath
    }
    Assert-True ([int]$dump.result.structuredContent.written -eq 16) "dump.region failed"
    $dumpBytes = [System.IO.File]::ReadAllBytes($dumpPath)
    $dumpHex = ($dumpBytes | ForEach-Object { $_.ToString("X2") }) -join " "
    Assert-True ($dumpHex -eq $testPattern) "dump.region content did not match written bytes"
    Remove-Item -LiteralPath $dumpPath -Force

    $moduleDumpPath = Join-Path $env:TEMP ("ldt-smoke-module-{0}.bin" -f ([guid]::NewGuid().ToString("N")))
    $moduleDump = Invoke-LdtTool -Id 38 -Name "dump.module" -Arguments @{
        pid = $targetPid
        base = [string]$toolModule.base
        path = $moduleDumpPath
    } -TimeoutMs 20000
    Assert-True ([int]$moduleDump.result.structuredContent.written -gt 0) "dump.module failed"
    Assert-True ((Test-Path -LiteralPath $moduleDumpPath) -and ((Get-Item -LiteralPath $moduleDumpPath).Length -gt 0)) "dump.module did not create a non-empty file"
    Remove-Item -LiteralPath $moduleDumpPath -Force

    $peDumpPath = Join-Path $env:TEMP ("ldt-smoke-pe-{0}.exe" -f ([guid]::NewGuid().ToString("N")))
    $peDump = Invoke-LdtTool -Id 39 -Name "dump.pe" -Arguments @{
        pid = $targetPid
        base = [string]$toolModule.base
        path = $peDumpPath
    } -TimeoutMs 20000
    Assert-True ([int]$peDump.result.structuredContent.written -gt 0) "dump.pe failed"
    Assert-True ((Test-Path -LiteralPath $peDumpPath) -and ((Get-Item -LiteralPath $peDumpPath).Length -gt 0)) "dump.pe did not create a non-empty file"
    Remove-Item -LiteralPath $peDumpPath -Force

    $miniDumpPath = Join-Path $env:TEMP ("ldt-smoke-mini-{0}.dmp" -f ([guid]::NewGuid().ToString("N")))
    $miniDump = Invoke-LdtTool -Id 40 -Name "dump.minidump" -Arguments @{
        pid = $targetPid
        path = $miniDumpPath
        type = "normal"
    } -TimeoutMs 20000
    Assert-True ([bool]$miniDump.result.structuredContent.ok) "dump.minidump failed"
    Assert-True ((Test-Path -LiteralPath $miniDumpPath) -and ((Get-Item -LiteralPath $miniDumpPath).Length -gt 0)) "dump.minidump did not create a non-empty file"
    Remove-Item -LiteralPath $miniDumpPath -Force

    $free = Invoke-LdtTool -Id 6 -Name "memory.free" -Arguments @{
        pid = $targetPid
        address = $address
    }
    Assert-True ([bool]$free.result.structuredContent.ok) "memory.free failed"

    $notepad = (Resolve-Path $DebugTargetPath).Path
    $launch = Invoke-LdtTool -Id 7 -Name "debug.launch" -Arguments @{
        command = $notepad
    }
    $debugPid = [int]$launch.result.structuredContent.pid
    Assert-True ($debugPid -gt 0) "debug.launch did not return a PID"

    $statusContent = Wait-DebugStatus -ExpectedPid $debugPid -RequirePaused $true
    Assert-True ([bool]$statusContent.running) "debug.status did not report running=true"
    Assert-True ([bool]$statusContent.paused) "debug.status did not report paused=true"
    Assert-True ([int]$statusContent.pid -eq $debugPid) "debug.status PID mismatch"
    Assert-True ([string]$statusContent.current_ip -ne "0x0") "debug.status did not report current_ip"

    $disasm = Invoke-LdtTool -Id 13 -Name "debug.disassemble" -Arguments @{
        pid = $debugPid
        address = [string]$statusContent.current_ip
        size = 32
        count = 4
    }
    Assert-True ([int]$disasm.result.structuredContent.count -gt 0) "debug.disassemble returned no instructions"

    $debugThreads = Invoke-LdtTool -Id 41 -Name "thread.list" -Arguments @{
        pid = $debugPid
    }
    $debugThreadRows = @($debugThreads.result.structuredContent.threads)
    Assert-True ($debugThreadRows.Count -gt 0) "thread.list returned no debuggee threads"

    $debugTid = [int]$statusContent.paused_tid
    if ($debugTid -eq 0) {
        $debugTid = [int]$debugThreadRows[0].tid
    }
    $debugContext = Invoke-LdtTool -Id 42 -Name "thread.context" -Arguments @{
        pid = $debugPid
        tid = $debugTid
    }
    Assert-True ([string]$debugContext.result.structuredContent.ip -ne "0x0") "thread.context did not read debuggee IP"

    $callstack = Invoke-LdtTool -Id 43 -Name "debug.callstack" -Arguments @{
        pid = $debugPid
        tid = $debugTid
    } -TimeoutMs 20000
    Assert-True ($null -ne $callstack.result.structuredContent.count) "debug.callstack did not return a count"

    $eventsBeforeStep = Invoke-LdtTool -Id 52 -Name "debug.events"
    $eventCountBeforeStep = [int]$eventsBeforeStep.result.structuredContent.count

    $step = Invoke-LdtTool -Id 44 -Name "debug.step_into"
    Assert-True ([bool]$step.result.structuredContent.ok) "debug.step_into failed"
    $statusAfterStep = Wait-DebugPauseAfterStep -PreviousIp ([string]$statusContent.current_ip) -PreviousEventCount $eventCountBeforeStep

    $setBreakpoint = Invoke-LdtTool -Id 15 -Name "debug.breakpoint.set" -Arguments @{
        pid = $debugPid
        address = [string]$statusAfterStep.current_ip
    }
    Assert-True ([bool]$setBreakpoint.result.structuredContent.ok) "debug.breakpoint.set failed"

    $breakpoints = Invoke-LdtTool -Id 16 -Name "debug.breakpoint.list"
    Assert-True ([int]$breakpoints.result.structuredContent.count -ge 1) "debug.breakpoint.list returned no breakpoints"

    $removeBreakpoint = Invoke-LdtTool -Id 17 -Name "debug.breakpoint.remove" -Arguments @{
        pid = $debugPid
        address = [string]$statusAfterStep.current_ip
    }
    Assert-True ([bool]$removeBreakpoint.result.structuredContent.ok) "debug.breakpoint.remove failed"

    $setHwBreakpoint = Invoke-LdtTool -Id 45 -Name "debug.hwbreakpoint.set" -Arguments @{
        pid = $debugPid
        address = [string]$statusAfterStep.current_ip
        kind = "execute"
        size = 1
    }
    Assert-True ([bool]$setHwBreakpoint.result.structuredContent.ok) "debug.hwbreakpoint.set failed"

    $hwBreakpoints = Invoke-LdtTool -Id 46 -Name "debug.hwbreakpoint.list"
    Assert-True ([int]$hwBreakpoints.result.structuredContent.count -ge 1) "debug.hwbreakpoint.list returned no breakpoints"

    $removeHwBreakpoint = Invoke-LdtTool -Id 47 -Name "debug.hwbreakpoint.remove" -Arguments @{
        pid = $debugPid
        address = [string]$statusAfterStep.current_ip
    }
    Assert-True ([bool]$removeHwBreakpoint.result.structuredContent.ok) "debug.hwbreakpoint.remove failed"

    $debugAlloc = Invoke-LdtTool -Id 53 -Name "memory.alloc" -Arguments @{
        pid = $debugPid
        size = 16
        protect = "RW"
    }
    $debugAllocAddress = [string]$debugAlloc.result.structuredContent.address
    Assert-True ($debugAllocAddress.Length -gt 0) "debuggee memory.alloc did not return an address"

    $setMemBreakpoint = Invoke-LdtTool -Id 48 -Name "debug.membreakpoint.set" -Arguments @{
        pid = $debugPid
        address = $debugAllocAddress
        size = 1
        kind = "access"
    }
    Assert-True ([bool]$setMemBreakpoint.result.structuredContent.ok) "debug.membreakpoint.set failed"

    $memBreakpoints = Invoke-LdtTool -Id 49 -Name "debug.membreakpoint.list"
    Assert-True ([int]$memBreakpoints.result.structuredContent.count -ge 1) "debug.membreakpoint.list returned no breakpoints"

    $removeMemBreakpoint = Invoke-LdtTool -Id 50 -Name "debug.membreakpoint.remove" -Arguments @{
        pid = $debugPid
        address = $debugAllocAddress
    }
    Assert-True ([bool]$removeMemBreakpoint.result.structuredContent.ok) "debug.membreakpoint.remove failed"

    $debugFree = Invoke-LdtTool -Id 54 -Name "memory.free" -Arguments @{
        pid = $debugPid
        address = $debugAllocAddress
    }
    Assert-True ([bool]$debugFree.result.structuredContent.ok) "debuggee memory.free failed"

    $events = Invoke-LdtTool -Id 9 -Name "debug.events"
    Assert-True ([int]$events.result.structuredContent.count -gt 0) "debug.events returned no events"

    $run = Invoke-LdtTool -Id 14 -Name "debug.run"
    Assert-True ([bool]$run.result.structuredContent.ok) "debug.run failed"
    Start-Sleep -Milliseconds 500

    $terminate = Invoke-LdtTool -Id 10 -Name "debug.terminate"
    if (-not ([bool]$terminate.result.structuredContent.ok)) {
        $terminateStatus = Invoke-LdtTool -Id 55 -Name "debug.status"
        $terminateEvents = Invoke-LdtTool -Id 56 -Name "debug.events"
        Write-Host ($terminate | ConvertTo-Json -Depth 8 -Compress)
        Write-Host ($terminateStatus | ConvertTo-Json -Depth 8 -Compress)
        Write-Host ($terminateEvents | ConvertTo-Json -Depth 8 -Compress)
    }
    Assert-True ([bool]$terminate.result.structuredContent.ok) "debug.terminate failed"

    [pscustomobject]@{
        ok = $true
        tool_pid = $targetPid
        debug_pid = $debugPid
        window_count = [int]$windows.result.structuredContent.windows.Count
        window_hwnd = $toolHwnd
        window_title_tested = $smokeTitle
        module_count = $moduleRows.Count
        thread_count = $threadRows.Count
        structure_rows = [int]$structure.result.structuredContent.count
        pointer_scan_count = [int]$pointerScan.result.structuredContent.count
        module_import_count = [int]$imports.result.structuredContent.count
        module_export_count = [int]$exports.result.structuredContent.count
        injected_dll = $injectDllPath
        inject_exit_code = [int64]$inject.result.structuredContent.exit_code
        debug_event_count = [int]$events.result.structuredContent.count
        disasm_count = [int]$disasm.result.structuredContent.count
        callstack_count = [int]$callstack.result.structuredContent.count
        breakpoint_count = [int]$breakpoints.result.structuredContent.count
        hw_breakpoint_count = [int]$hwBreakpoints.result.structuredContent.count
        mem_breakpoint_count = [int]$memBreakpoints.result.structuredContent.count
        step_ip = [string]$statusAfterStep.current_ip
        memory_read = [string]$read.result.structuredContent.bytes
        watch_read = [string]$watchRows[0].current
        revert_read = [string]$readAfterRevert.result.structuredContent.bytes
        scan_hit = $address
        dump_read = $dumpHex
    } | ConvertTo-Json -Compress
}
finally {
    Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    if ($toolProcess -and -not $toolProcess.HasExited) {
        Stop-Process -Id $toolProcess.Id -Force
    }
}
