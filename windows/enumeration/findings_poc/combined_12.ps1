#requires -Version 5.1
#requires -PSEdition Desktop
<#
.SYNOPSIS
    Read-only local Windows security configuration audit.
.DESCRIPTION
    -TextEvidence is retained for compatibility; TXT export is now enabled by default.
.EXAMPLE
    .\Windows-Audit.ps1
.EXAMPLE
    .\Windows-Audit.ps1 -OutputDirectory C:\Audit -PassThru
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Get-Location).Path,
    [switch]$NoExport,
    [switch]$SkipServiceAcl,
    [switch]$PassThru,
    [switch]$TextEvidence,
    [ValidateRange(40,4096)][int]$EvidenceWidth = 120
)

& {
    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') { throw 'This audit requires Windows.' }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run from 64-bit Windows PowerShell to avoid registry redirection.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $stamp = Get-Date
    $results = New-Object 'System.Collections.Generic.List[object]'
    $aclRows = New-Object 'System.Collections.Generic.List[object]'
    $aclErrors = New-Object 'System.Collections.Generic.List[object]'
    $commandRows = New-Object 'System.Collections.Generic.List[object]'

    function Quote-Literal {
        param([string]$Value)
        "'" + $Value.Replace("'", "''") + "'"
    }
    function Invoke-Evidence {
        param([string]$Command,[scriptblock]$Query)
        if ($NoExport) { & $Query; return }
        $captured = New-Object 'System.Collections.Generic.List[object]'
        $failure = $null
        try { & $Query | ForEach-Object { [void]$captured.Add($_) } }
        catch { $failure = $_ }
        $formatted = ''
        $formatError = ''
        try {
            if ($captured.Count) { $formatted = $captured.ToArray() | Out-String -Width $EvidenceWidth }
        } catch { $formatError = 'Output formatting failed: ' + $_.Exception.Message }
        $errorText = if ($failure) { $failure | Out-String -Width $EvidenceWidth } else { '' }
        if ($formatError) { $errorText += $formatError }
        $sequence = $commandRows.Count + 1
        # Avoid a single huge Excel cell; preserve all characters and newlines.
        $length = [Math]::Max($formatted.Length, $errorText.Length)
        $partCount = [Math]::Max(1, [int][Math]::Ceiling($length / 24000.0))
        for ($i = 0; $i -lt $partCount; $i++) {
            $offset = $i * 24000
            $outPart = if ($offset -lt $formatted.Length) { $formatted.Substring($offset,[Math]::Min(24000,$formatted.Length-$offset)) } else { '' }
            $errPart = if ($offset -lt $errorText.Length) { $errorText.Substring($offset,[Math]::Min(24000,$errorText.Length-$offset)) } else { '' }
            [void]$commandRows.Add([pscustomobject][ordered]@{
                RecordType='Command'; Computer=$env:COMPUTERNAME; User=$identity.Name; Time=$stamp.ToString('o')
                Id=$auditCheckId; Check=$auditCheckName; Status=''; Expected=''; Evidence=''; Note=''
                CommandSequence=$sequence; OutputPart=($i+1); OutputParts=$partCount
                RawCommand=$Command; RawOutput=$outPart; RawError=$errPart
            })
        }
        if ($failure) { throw $failure }
        $captured.ToArray()
    }

    function Read-Reg {
        param([string]$Path, [string]$Name, [switch]$SchemeOnly)
        $pathLiteral = Quote-Literal $Path
        $nameLiteral = Quote-Literal $Name
        # The query records the exact value-read expression with resolved arguments.
        $command = '& { try { $key = Get-Item -LiteralPath ' + $pathLiteral + ' -ErrorAction Stop } catch [System.Management.Automation.ItemNotFoundException] { return }; try { $key.GetValue(' + $nameLiteral + ', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $key.Close() } }'
        if ($SchemeOnly) {
            # Preserve the previous audit's privacy boundary: never export the PAC URL.
            $command = '& { $v = ' + $command + '; if ($v -match ''^([a-z][a-z0-9+.-]*):'') { $Matches[1] } elseif ($v) { ''Unknown'' } else { ''NotConfigured'' } }'
        }
        Invoke-Evidence $command {
            $value = $null
            try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
            catch [System.Management.Automation.ItemNotFoundException] { $key = $null }
            if ($null -ne $key) {
                try { $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
                finally { $key.Close() }
            }
            if ($SchemeOnly) {
                if ($value -match '^([a-z][a-z0-9+.-]*):') { $Matches[1] }
                elseif ($value) { 'Unknown' } else { 'NotConfigured' }
            } else { $value }
        }
    }
    function Read-RegList {
        param([string]$Path)
        $command = '& { try { $key = Get-Item -LiteralPath ' + (Quote-Literal $Path) + ' -ErrorAction Stop } catch [System.Management.Automation.ItemNotFoundException] { return }; try { foreach ($name in $key.GetValueNames()) { $key.GetValue($name) } } finally { $key.Close() } }'
        Invoke-Evidence $command {
            try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
            catch [System.Management.Automation.ItemNotFoundException] { return }
            try { foreach ($name in $key.GetValueNames()) { $key.GetValue($name) } }
            finally { $key.Close() }
        }
    }
    function Add-Result {
        param([string]$Id,[string]$Check,[string]$Status,[string]$Expected,$Evidence,[string]$Note)
        $row = [pscustomobject][ordered]@{
            Computer = $env:COMPUTERNAME; User = $identity.Name; Time = $stamp.ToString('o')
            Id = $Id; Check = $Check; Status = $Status; Expected = $Expected
            Evidence = (ConvertTo-Json -InputObject $Evidence -Depth 8 -Compress)
            Note = $Note
        }
        [void]$results.Add($row)
        $color = switch ($Status) { Pass {'Green'} Fail {'Red'} Review {'Yellow'} Unknown {'Yellow'} default {'Gray'} }
        Write-Host ('[{0,-7}] {1}: {2}' -f $Status,$Id,$Check) -ForegroundColor $color
    }
    function Invoke-Check {
        param([string]$Id,[string]$Name,[scriptblock]$Body)
        $auditCheckId = $Id; $auditCheckName = $Name
        try { & $Body }
        catch { Add-Result $Id $Name 'Unknown' '' @{Error=$_.Exception.Message} 'Check could not complete.' }
    }
    function Test-Expected {
        param($Actual,$Expected,[string]$Missing='Unknown')
        if ($null -eq $Actual) { return $Missing }
        if ($Actual -eq $Expected) { return 'Pass' }
        return 'Fail'
    }
    function Read-PSPolicy {
        param([string]$Relative,[string]$Name)
        $base = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        $machine = Read-Reg "HKLM:\$base$Relative" $Name
        $user = Read-Reg "HKCU:\$base$Relative" $Name
        $effective = if ($null -ne $machine) { $machine } else { $user }
        [pscustomobject]@{Machine=$machine; User=$user; Effective=$effective}
    }

    Write-Host "Windows audit | $env:COMPUTERNAME | $($identity.Name) | Elevated: $elevated"
    Invoke-Check 'WIN-01' 'ClickOnce Internet trust prompting' {
        $path = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\Security\TrustManager\PromptingLevel'
        $defaults = [ordered]@{MyComputer='Enabled';LocalIntranet='Enabled';Internet='AuthenticodeRequired';TrustedSites='Enabled';UntrustedSites='Disabled'}
        $views = @($path)
        if ([Environment]::Is64BitOperatingSystem) { $views += 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\Security\TrustManager\PromptingLevel' }
        foreach ($view in $views) {
            $zones = [ordered]@{}
            foreach ($zone in $defaults.Keys) {
                $v = Read-Reg $view $zone
                $zones[$zone] = @{Configured=$v; Effective= $(if ($null -eq $v) {$defaults[$zone]} else {$v})}
            }
            $internet = $zones['Internet'].Effective
            $state = if ($internet -eq 'Disabled') {'Pass'} elseif ($internet -in @('Enabled','AuthenticodeRequired')) {'Fail'} else {'Unknown'}
            Add-Result 'WIN-01' 'ClickOnce Internet trust prompting' $state 'Disabled' @{Path=$view;Zones=$zones} 'Disabled suppresses user trust prompts; explicitly trusted publishers may still be allowed.'
        }
    }
    Invoke-Check 'WIN-02' 'Credential Guard' {
        $policy = Read-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' 'LsaCfgFlags'
        $local = Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaCfgFlags'
        $effective = if ($null -ne $policy) {$policy} else {$local}
        $evidence = @{Policy=$policy;Local=$local;Effective=$effective}
        try {
            $dg = (Invoke-Evidence "Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard" { Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard })
            if ($null -eq $dg -or $null -eq $dg.SecurityServicesRunning) {throw 'Runtime state unavailable.'}
            $evidence.Configured = @($dg.SecurityServicesConfigured)
            $evidence.Running = @($dg.SecurityServicesRunning)
            $state = if ($dg.SecurityServicesRunning -contains 1) {'Pass'} else {'Fail'}
        } catch { $state='Unknown'; $evidence.RuntimeError=$_.Exception.Message }
        Add-Result 'WIN-02' 'Credential Guard' $state 'Credential Guard running (service 1)' $evidence 'Runtime state takes precedence; absent registry values do not prove disabled.'
    }
    Invoke-Check 'WIN-03' 'IPv6 configuration' {
        $path='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
        $v=Read-Reg $path 'DisabledComponents'
        $mask=if ($null -eq $v) {0} else {[int64]$v -band 4294967295L}
        Add-Result 'WIN-03' 'IPv6 configuration' 'Review' 'Organisation-specific IPv6 policy' @{Path=$path;Configured=$v;Mask=('0x{0:X}' -f $mask);PreferIPv4=[bool]($mask -band 32);DisableTunnel=[bool]($mask -band 1);DisableNonTunnel=[bool]($mask -band 16)} 'IPv6 is not inherently insecure; Microsoft recommends leaving it enabled. Registry state is not live adapter state.'
    }
    Invoke-Check 'WIN-04A' 'LLMNR' {
        $p='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; $v=Read-Reg $p 'EnableMulticast'
        Add-Result 'WIN-04A' 'LLMNR' (Test-Expected $v 0 'Fail') 'EnableMulticast=0' @{Path=$p;Value=$v} 'Absent policy does not explicitly disable LLMNR.'
    }
    Invoke-Check 'WIN-04B' 'NetBIOS over TCP/IP' {
        $p='HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'; $node=Read-Reg $p 'NodeType'; $dhcp=Read-Reg $p 'DhcpNodeType'
        $adapters=@(Invoke-Evidence "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description,TcpipNetbiosOptions" { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description,TcpipNetbiosOptions })
        $state=if ($adapters.Count -eq 0) {'Unknown'} elseif (@($adapters | Where-Object {$_.TcpipNetbiosOptions -eq 1}).Count) {'Fail'} elseif (@($adapters | Where-Object {$null -eq $_.TcpipNetbiosOptions -or $_.TcpipNetbiosOptions -ne 2}).Count) {'Review'} else {'Pass'}
        Add-Result 'WIN-04B' 'NetBIOS over TCP/IP' $state 'Disabled (2) on applicable IP-enabled adapters' @{NodeType=$node;DhcpNodeType=$dhcp;Adapters=$adapters} 'Node type is not equivalent to NetBIOS enablement; 0 inherits DHCP.'
    }
    Invoke-Check 'WIN-04C' 'mDNS' {
        $p='HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; $v=Read-Reg $p 'EnableMDNS'
        $state=if ($null -eq $v) {'Review'} else {Test-Expected $v 0}
        Add-Result 'WIN-04C' 'mDNS' $state 'EnableMDNS=0 (where required)' @{Path=$p;Value=$v} 'Registry configuration only; applications may implement their own mDNS.'
    }
    Invoke-Check 'WIN-05' 'LAPS policy' {
        $paths=@('HKLM:\Software\Microsoft\Policies\LAPS','HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS','HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config','HKLM:\Software\Policies\Microsoft Services\AdmPwd')
        $rows=@(foreach ($p in $paths) {
            [pscustomobject]@{Path=$p;BackupDirectory=(Read-Reg $p 'BackupDirectory');AdmPwdEnabled=(Read-Reg $p 'AdmPwdEnabled');PasswordAgeDays=(Read-Reg $p 'PasswordAgeDays');PasswordLength=(Read-Reg $p 'PasswordLength');PasswordComplexity=(Read-Reg $p 'PasswordComplexity')}
        })
        $modern=@($rows | Where-Object {$_.BackupDirectory -in @(1,2)})
        $legacy=@($rows | Where-Object {$_.AdmPwdEnabled -eq 1})
        $state=if ($modern.Count -or $legacy.Count) {'Review'} else {'Fail'}
        Add-Result 'WIN-05' 'LAPS policy' $state 'Password backup configured and verified' $rows 'Policy signals only; verify effective policy, successful rotation and backup separately. No passwords queried.'
    }
    Invoke-Check 'WIN-06' 'LSA protection' {
        $p='HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $v=Read-Reg $p 'RunAsPPL'; $boot=Read-Reg $p 'RunAsPPLBoot'
        $ev=@{Path=$p;RunAsPPL=$v;RunAsPPLBoot=$boot}
        $state='Review'
        try {
            $os=Invoke-Evidence 'Get-CimInstance Win32_OperatingSystem' { Get-CimInstance Win32_OperatingSystem }
            $eventCommand = "Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Wininit';Id=12;StartTime=[datetime]'$($os.LastBootUpTime.ToString('o'))'} -MaxEvents 1"
            $event=Invoke-Evidence $eventCommand { Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Wininit';Id=12;StartTime=$os.LastBootUpTime} -MaxEvents 1 }
            if ($event) {$ev.Event12=$event.TimeCreated.ToString('o');$state='Pass'}
        } catch {$ev.EventQuery=$_.Exception.Message}
        if ($state -ne 'Pass' -and $v -eq 0) {$state='Fail'}
        Add-Result 'WIN-06' 'LSA protection' $state 'LSASS protected-process startup confirmed' $ev 'Missing setting/event is not proof of disabled protection; automatic enablement and UEFI state vary.'
    }
    Invoke-Check 'WIN-07A' 'PowerShell script execution policy' {
        $enabled=Read-PSPolicy '' 'EnableScripts'; $policy=Read-PSPolicy '' 'ExecutionPolicy'
        $all=@(Invoke-Evidence 'Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy' { Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy })
        Add-Result 'WIN-07A' 'PowerShell script execution policy' 'Review' 'Approved enterprise execution policy' @{EnableScripts=$enabled;Policy=$policy;Effective=(Invoke-Evidence 'Get-ExecutionPolicy' { Get-ExecutionPolicy });Scopes=$all} 'Execution policy is not a security boundary. Machine policy precedes user policy.'
    }
    Invoke-Check 'WIN-07B' 'PowerShell script block logging' {
        $v=Read-PSPolicy '\ScriptBlockLogging' 'EnableScriptBlockLogging'
        Add-Result 'WIN-07B' 'PowerShell script block logging' (Test-Expected $v.Effective 1 'Fail') 'Enabled by policy' $v 'Windows PowerShell policy; does not test log forwarding.'
    }
    Invoke-Check 'WIN-07C' 'PowerShell module logging' {
        $v=Read-PSPolicy '\ModuleLogging' 'EnableModuleLogging'; $p='SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'
        $machine=@(Read-RegList "HKLM:\$p");$user=@(Read-RegList "HKCU:\$p")
        $modules=if ($null -ne $v.Machine) {$machine} else {$user}
        $state=if ($v.Effective -ne 1) {'Fail'} elseif ($modules -contains '*') {'Pass'} else {'Review'}
        Add-Result 'WIN-07C' 'PowerShell module logging' $state 'Enabled; wildcard or approved module coverage' @{Policy=$v;MachineModules=$machine;UserModules=$user} 'Review selective logging coverage.'
    }
    Invoke-Check 'WIN-07D' 'PowerShell transcription' {
        $v=Read-PSPolicy '\Transcription' 'EnableTranscripting';$dir=Read-PSPolicy '\Transcription' 'OutputDirectory'
        Add-Result 'WIN-07D' 'PowerShell transcription' (Test-Expected $v.Effective 1 'Fail') 'Enabled where required' @{Policy=$v;Directory=$dir} 'Validate transcript storage permissions and retention separately.'
    }
    foreach ($spec in @(@{Id='WIN-08A';Name='SMB1 server protocol';Cmd='Get-SmbServerConfiguration';Property='EnableSMB1Protocol';Expected=$false},@{Id='WIN-08B';Name='SMB server signing';Cmd='Get-SmbServerConfiguration';Property='RequireSecuritySignature';Expected=$true},@{Id='WIN-08C';Name='SMB client signing';Cmd='Get-SmbClientConfiguration';Property='RequireSecuritySignature';Expected=$true})) {
        Invoke-Check $spec.Id $spec.Name {
            $cfg=Invoke-Evidence $spec.Cmd { & $spec.Cmd }; $value=$cfg.($spec.Property)
            Add-Result $spec.Id $spec.Name (Test-Expected $value $spec.Expected) "$($spec.Property)=$($spec.Expected)" @{Value=$value;Property=$spec.Property} 'Local SMB configuration.'
        }
    }
    Invoke-Check 'WIN-08D' 'SMB server name hardening' {
        $v=(Invoke-Evidence '(Get-SmbServerConfiguration).SmbServerNameHardeningLevel' { (Get-SmbServerConfiguration).SmbServerNameHardeningLevel })
        $state=if ($null -eq $v) {'Unknown'} elseif ($v -in @(1,2)) {'Pass'} else {'Fail'}
        Add-Result 'WIN-08D' 'SMB server name hardening' $state 'Level 1 or 2 (source baseline)' @{Value=$v} 'Level 2 is stricter; validate compatibility with local policy.'
    }
    Invoke-Check 'WIN-09' 'USB device installation restrictions' {
        $p='HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
        $settings=@('DenyDeviceClasses','DenyDeviceIDs','DenyInstanceIDs','DenyRemovableDevices','DenyUnspecified','AllowDenyLayered','AllowDeviceClasses','AllowDeviceIDs','AllowInstanceIDs','AllowAdminInstall')
        $rows=@(foreach ($n in $settings) {[pscustomobject]@{Setting=$n;Value=(Read-Reg $p $n);Entries=@(Read-RegList "$p\$n")}})
        $denies=@($rows | Where-Object {$_.Setting -like 'Deny*' -and $_.Value -eq 1})
        $state=if ($denies.Count) {'Review'} else {'Fail'}
        Add-Result 'WIN-09' 'USB device installation restrictions' $state 'Explicit relevant device installation restrictions' $rows 'A deny rule alone does not establish USB coverage; review IDs, classes, allow rules and layered policy.'
    }
    Invoke-Check 'WIN-10A' 'WPAD configuration' {
        $base='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
        $disable=Read-Reg "HKLM:\$base\WinHttp" 'DisableWpad';$auto=Read-Reg "HKCU:\$base" 'AutoDetect'
        $start=Read-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' 'Start'
        $hostsQuery = { Get-Content -LiteralPath "$env:windir\System32\drivers\etc\hosts" | ForEach-Object {($_ -split '#',2)[0].Trim()} | Where-Object {$_ -match '(?i)^\S+\s+.*(?:\s|^)wpad(?:\s|$)' -or $_ -match '(?i)^\S+\s+wpad(?:\s|$)'} }
        $hosts=@(Invoke-Evidence ($hostsQuery.ToString().Trim()) $hostsQuery)
        $blob=Read-Reg "HKCU:\$base\Connections" 'DefaultConnectionSettings'
        $flag=if ($null -ne $blob -and $blob.Length -gt 8) {[bool]($blob[8] -band 8)} else {$null}
        Add-Result 'WIN-10A' 'WPAD configuration' 'Review' 'Automatic discovery disabled where not needed' @{DisableWpad=$disable;UserAutoDetect=$auto;ConnectionAutoDetect=$flag;ServiceStart=$start;HostsEntries=$hosts} 'WinHTTP and user proxy configuration differ; hosts entries are not proof of mitigation. No network requests made.'
    }
    Invoke-Check 'WIN-10B' 'Proxy auto-configuration transport' {
        $p='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
        $schemes=@(foreach ($h in @('HKLM','HKCU')) { $scheme=Read-Reg "$($h):\$p" 'AutoConfigURL' -SchemeOnly; [pscustomobject]@{Hive=$h;Scheme=$scheme} })
        $state=if (@($schemes | Where-Object {$_.Scheme -eq 'http'}).Count) {'Fail'} elseif (@($schemes | Where-Object {$_.Scheme -notin @('https','NotConfigured')}).Count) {'Review'} else {'Pass'}
        Add-Result 'WIN-10B' 'Proxy auto-configuration transport' $state 'No explicitly configured HTTP PAC URL' $schemes 'Only scheme is recorded; PAC content is not downloaded.'
    }
    # Service registry ACL review: inspect permissions, never open keys for writing.
    # Broad principals are assessed even in an elevated run. Current-token group
    # matches are added only when not elevated; ACEs are not an effective-access test.
    function Add-AclError {
        param([string]$Path,[string]$Operation,$Record)
        [void]$aclErrors.Add([pscustomobject][ordered]@{Computer=$env:COMPUTERNAME;Key=$Path;Operation=$Operation;Error=$Record.Exception.Message})
    }
    function Inspect-ServiceAcl {
        param([string]$Path,[string]$Service,[string]$Scope)
        try {
            $acl=Invoke-Evidence ('Get-Acl -LiteralPath ' + (Quote-Literal $Path)) { Get-Acl -LiteralPath $Path }
            $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
            foreach ($ace in $rules) {
                if ($ace.AccessControlType -ne 'Allow') {continue}
                if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) {continue}
                $sid=$ace.IdentityReference.Value
                if (-not $auditSids.ContainsKey($sid)) {continue}
                $mask=[int64]$ace.RegistryRights
                $matched=@($rights.Keys | Where-Object {($mask -band $rights[$_]) -ne 0})
                if (-not $matched.Count) {continue}
                [void]$aclRows.Add([pscustomobject][ordered]@{
                    Computer=$env:COMPUTERNAME;Service=$Service;Scope=$Scope;Key=$Path
                    SID=$sid;Principal=$auditSids[$sid];Rights=($matched -join ', ')
                    Inherited=$ace.IsInherited;Assessment='Potential permission; review effective access'
                })
            }
            return $true
        } catch { Add-AclError $Path 'Read ACL' $_; return $false }
    }
    if ($SkipServiceAcl) {
        Add-Result 'WIN-11' 'Service registry ACLs' 'Skipped' 'Restricted service registry permissions' @{} 'Skipped by request.'
    } else {
        Invoke-Check 'WIN-11' 'Service registry ACLs' {
            $auditSids=@{'S-1-1-0'='Everyone';'S-1-5-11'='Authenticated Users';'S-1-5-32-545'='BUILTIN Users';'S-1-5-32-546'='BUILTIN Guests';'S-1-5-4'='Interactive'}
            if (-not $elevated) {
                foreach ($sid in @($identity.User)+@($identity.Groups)) {
                    $s=$sid.Value
                    if (-not $auditSids.ContainsKey($s)) {$auditSids[$s]='Current user/group'}
                }
            }
            $rights=[ordered]@{SetValue=2;CreateSubKey=4;Delete=65536;WriteDACL=262144;WriteOwner=524288;GenericAll=268435456;GenericWrite=1073741824}
            $root='HKLM:\SYSTEM\CurrentControlSet\Services'
            $services=@(Invoke-Evidence ('Get-ChildItem -LiteralPath ' + (Quote-Literal $root) + ' | Select-Object PSPath,PSChildName') { Get-ChildItem -LiteralPath $root | Select-Object PSPath,PSChildName })
            $attempted=0;$readable=0;$drivers=0
            foreach ($svc in $services) {
                $p=$svc.PSPath;$name=$svc.PSChildName
                try {
                    $type=Read-Reg $p 'Type'
                    if ($null -ne $type -and ($type -band 15)) {$drivers++;continue}
                } catch { Add-AclError $p 'Read service type' $_ }
                $attempted++
                if (Inspect-ServiceAcl $p $name 'Root') {$readable++}
                try { $children=@(Invoke-Evidence ('Get-ChildItem -LiteralPath ' + (Quote-Literal $p) + ' | Select-Object PSPath,PSChildName') { Get-ChildItem -LiteralPath $p | Select-Object PSPath,PSChildName }) }
                catch { Add-AclError $p 'Enumerate subkeys' $_;continue }
                foreach ($child in $children) {
                    $attempted++
                    if (Inspect-ServiceAcl $child.PSPath $name 'Subkey') {$readable++}
                }
            }
            $state=if ($aclRows.Count) {'Review'} elseif ($aclErrors.Count -or -not $attempted) {'Unknown'} else {'Pass'}
            Add-Result 'WIN-11' 'Service registry ACLs' $state 'No matching write-class Allow ACEs in assessed scope' @{Services=$services.Count;DriversSkipped=$drivers;Attempted=$attempted;Readable=$readable;Errors=$aclErrors.Count;MatchingAces=$aclRows.Count;Elevated=$elevated;CurrentTokenGroupsIncluded=(-not $elevated)} 'Root and immediate subkeys only. Allow ACEs are not effective-access proof; deny ACEs and token attributes require further review. Elevated runs assess common broad principals only.'
        }
    }

    function Export-AuditCsv {
        param($Rows,[string]$Path,[string]$Header)
        if ($Rows.Count -gt 0) { $Rows | Export-Csv -LiteralPath $Path -Encoding UTF8 -NoTypeInformation -NoClobber }
        else {
            if (Test-Path -LiteralPath $Path) {throw "Report already exists: $Path"}
            $Header | Set-Content -LiteralPath $Path -Encoding UTF8
        }
    }
    Write-Host "`n========== AUDIT SUMMARY =========="
    $results | Group-Object Status | Sort-Object Name | ForEach-Object { Write-Host ('{0,-8} {1}' -f $_.Name,$_.Count) }
    if (-not $NoExport) {
        $parent=New-Item -ItemType Directory -Path $OutputDirectory -Force
        $runName="{0}_WindowsAudit_{1}" -f $env:COMPUTERNAME,$stamp.ToString('yyyyMMdd_HHmmss_fff')
        $folder=New-Item -ItemType Directory -Path (Join-Path $parent.FullName $runName)
        $header='"Computer","User","Time","Id","Check","Status","Expected","Evidence","Note"'
        $categoryFields=@('RecordType','Computer','User','Time','Id','Check','Status','Expected','Evidence','Note','CommandSequence','OutputPart','OutputParts','RawCommand','RawOutput','RawError')
        $categoryHeader=($categoryFields | ForEach-Object {'"'+$_+'"'}) -join ',' 
        Export-AuditCsv $results (Join-Path $folder.FullName 'Summary.csv') $header

        # Group subchecks by their original finding category, including Unknown rows.
        $categories=[ordered]@{
            'WIN-01'='ClickOnce Execution Permitted from the Internet Zone'
            'WIN-02'='Credential Guard Not Enabled'
            'WIN-03'='IPv6 Enabled'
            'WIN-04'='Insecure Resolution Protocols Enabled'
            'WIN-05'='LAPS Not Configured'
            'WIN-06'='Lack of LSA Protection'
            'WIN-07'='PowerShell Security Features Not Configured'
            'WIN-08'='SMB Signing Not Required'
            'WIN-09'='USB Device Installation Restrictions Not Enforced'
            'WIN-10'='WPAD Enabled'
        }
        foreach ($id in $categories.Keys) {
            $rows=@($results | Where-Object { $_.Id -eq $id -or $_.Id -like "$id[A-Z]" })
            $categoryRows=@(
                foreach ($r in $rows) {
                    $r | Select-Object @{Name='RecordType';Expression={'Summary'}},Computer,User,Time,Id,Check,Status,Expected,Evidence,Note,CommandSequence,OutputPart,OutputParts,RawCommand,RawOutput,RawError
                }
                $commandRows | Where-Object { $_.Id -eq $id -or $_.Id -like "$id[A-Z]" } | Select-Object -Property $categoryFields
            )
            Export-AuditCsv $categoryRows (Join-Path $folder.FullName ($categories[$id]+'.csv')) $categoryHeader
        }

        # A single ACL category report preserves summary, permissions and errors.
        # Keep identical columns across record types so Export-Csv retains all fields.
        $serviceRows=@(
            foreach ($r in $results | Where-Object { $_.Id -eq 'WIN-11' }) {
                [pscustomobject][ordered]@{
                    RecordType='Summary'; Computer=$r.Computer; User=$r.User; Time=$r.Time
                    Id=$r.Id; Check=$r.Check; Status=$r.Status; Expected=$r.Expected
                    Evidence=$r.Evidence; Note=$r.Note
                    Service=''; Scope=''; Key=''; SID=''; Principal=''; Rights=''
                    Inherited=''; Assessment=''; Operation=''; Error=''
                }
            }
            foreach ($r in $aclRows) {
                [pscustomobject][ordered]@{
                    RecordType='Permission'; Computer=$r.Computer; User=$identity.Name; Time=$stamp.ToString('o')
                    Id='WIN-11'; Check='Service registry ACLs'; Status='Review'; Expected=''
                    Evidence=''; Note=''
                    Service=$r.Service; Scope=$r.Scope; Key=$r.Key; SID=$r.SID; Principal=$r.Principal
                    Rights=$r.Rights; Inherited=$r.Inherited; Assessment=$r.Assessment; Operation=''; Error=''
                }
            }
            foreach ($r in $aclErrors) {
                [pscustomobject][ordered]@{
                    RecordType='Error'; Computer=$r.Computer; User=$identity.Name; Time=$stamp.ToString('o')
                    Id='WIN-11'; Check='Service registry ACLs'; Status='Unknown'; Expected=''
                    Evidence=''; Note=''
                    Service=''; Scope=''; Key=$r.Key; SID=''; Principal=''; Rights=''
                    Inherited=''; Assessment=''; Operation=$r.Operation; Error=$r.Error
                }
            }
            $commandRows | Where-Object Id -eq 'WIN-11'
        )
        $serviceFields = $categoryFields + @('Service','Scope','Key','SID','Principal','Rights','Inherited','Assessment','Operation','Error')
        $serviceHeader=($serviceFields | ForEach-Object {'"'+$_+'"'}) -join ','
        Export-AuditCsv @($serviceRows | Select-Object -Property $serviceFields) (Join-Path $folder.FullName 'Writable Service Registry Subkeys.csv') $serviceHeader
        $structured=@($results | ForEach-Object {
            [pscustomobject]@{Computer=$_.Computer;User=$_.User;Time=$_.Time;Id=$_.Id;Check=$_.Check;Status=$_.Status;Expected=$_.Expected;Evidence=(ConvertFrom-Json -InputObject $_.Evidence);Note=$_.Note}
        })
        $report=[ordered]@{Computer=$env:COMPUTERNAME;User=$identity.Name;Time=$stamp.ToString('o');Elevated=$elevated;Findings=$structured;ServiceRegistryPermissions=@($aclRows.ToArray());ServiceRegistryErrors=@($aclErrors.ToArray());CommandEvidence=@($commandRows.ToArray());EvidenceWidth=$EvidenceWidth}
        $report | ConvertTo-Json -Depth 12 | Out-File -LiteralPath (Join-Path $folder.FullName 'Windows-Audit.json') -Encoding UTF8 -NoClobber
        # Separate source + console-output evidence files. Each script is run in a child scope.
        # The CSV assessment is independent; these original-style evidence scripts re-query local state.
        $evidenceScripts = [ordered]@{}
        $evidenceScripts['ClickOnce Execution Permitted from the Internet Zone'] = @'
$key = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\Security\TrustManager\PromptingLevel'

$defaults = [ordered]@{
MyComputer = 'Enabled'; LocalIntranet = 'Enabled'; Internet = 'AuthenticodeRequired'
TrustedSites = 'Enabled'; UntrustedSites = 'Disabled'
}
$desc = @{
'Enabled' = 'The ClickOnce trust prompt is displayed so that end users can grant trust to ClickOnce applications.'
'Disabled' = "The ClickOnce trust prompt isn't displayed. Only ClickOnce applications that are signed with an explicitly trusted certificate will be installed."
'AuthenticodeRequired' = "The ClickOnce trust prompt is only displayed if ClickOnce applications are signed with a certificate that identifies the publisher. Otherwise, the ClickOnce application won't be installed."
}

$props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
$internet = $null
$rows = foreach ($zone in $defaults.Keys) {
$configured = $props.$zone
$value = if ($configured) { $configured } else { $defaults[$zone] }
$tag = if ($configured) { '' } else { ' (default)' }
if ($zone -eq 'Internet') { $internet = $value }
[PSCustomObject]@{ Zone = $zone; Value = "$value$tag"; Description = $desc[$value] }
}
$rows | Format-List
if ($internet -ne 'Disabled') {
"RESULT: Internet zone is '$internet' (not 'Disabled') - ClickOnce execution from the Internet zone is permitted."
} else {
"RESULT: Internet zone is 'Disabled' - ClickOnce execution from the Internet zone is prevented."
}
'@
        $evidenceScripts['Credential Guard Not Enabled'] = @'
# Credential Guard configuration (read-only)
$policyKey = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
$lsaKey = 'HKLM\SYSTEM\CurrentControlSet\Control\LSA'
$valueName = 'LsaCfgFlags' # 0=disabled, 1=enabled w/ UEFI lock, 2=enabled w/o lock

$policyData = (Get-ItemProperty -Path "Registry::$policyKey" -Name $valueName -ErrorAction SilentlyContinue).$valueName
$lsaData = (Get-ItemProperty -Path "Registry::$lsaKey" -Name $valueName -ErrorAction SilentlyContinue).$valueName

# Policy value takes precedence over the LSA key
$effective = if ($null -ne $policyData) { $policyData } elseif ($null -ne $lsaData) { $lsaData } else { $null }
$lsaDesc = switch ($effective) {
0 { 'Credential Guard is explicitly disabled.' }
1 { 'Credential Guard is enabled with UEFI lock.' }
2 { 'Credential Guard is enabled without UEFI lock.' }
default { 'Credential Guard is not configured.' }
}

# Actual runtime state (service id 1 = Credential Guard)
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
$configured = [bool]($dg.SecurityServicesConfigured -contains 1)
$running = [bool]($dg.SecurityServicesRunning -contains 1)
$cgDesc = "$(if ($configured) {'Credential Guard is configured.'} else {'Credential Guard is not configured.'}) " +
"$(if ($running) {'Credential Guard is running.'} else {'Credential Guard is not running.'})"

[PSCustomObject]@{
LsaCfgFlagsPolicyKey = $policyKey
LsaCfgFlagsPolicyValue = $valueName
LsaCfgFlagsPolicyData = if ($null -ne $policyData) { $policyData } else { '(null)' }
LsaCfgFlagsKey = $lsaKey
LsaCfgFlagsValue = $valueName
LsaCfgFlagsData = if ($null -ne $lsaData) { $lsaData } else { '(null)' }
LsaCfgFlagsDescription = $lsaDesc
CredentialGuardConfigured = $configured
CredentialGuardRunning = $running
CredentialGuardDescription = $cgDesc
} | Format-List
'@
        $evidenceScripts['IPv6 Enabled'] = @'
$key = 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters'
$data = (Get-ItemProperty -Path "Registry::$key" -Name 'DisabledComponents' -ErrorAction SilentlyContinue).DisabledComponents
$isDefault = ($null -eq $data)
$dc = if ($isDefault) { 0 } else { [int64]$data }
$tag = if ($isDefault) { ' (default)' } else { '' }
$preferIPv4 = [bool]($dc -band 0x20) # bit 5
$disTunnel = [bool]($dc -band 0x01) # bit 0
$disNonTunnel = [bool]($dc -band 0x10) # bit 4
$desc = @(
if ($preferIPv4) { "IPv4 is preferred over IPv6$tag." } else { "IPv6 is preferred over IPv4$tag." }
if ($disTunnel) { "IPv6 is disabled on all tunnel interfaces$tag." } else { "IPv6 is enabled on all tunnel interfaces$tag." }
if ($disNonTunnel) { "IPv6 is disabled on all non-tunnel interfaces$tag." } else { "IPv6 is enabled on all non-tunnel interfaces$tag." }
) -join ' '
[PSCustomObject]@{
Key = $key
Value = 'DisabledComponents'
Data = if ($isDefault) { '(null)' } else { $data }
Default = 0
PreferIPv4OverIPv6 = $preferIPv4
DisableIPv6OnAllTunnelInterfaces = $disTunnel
DisableIPv6OnAllNonTunnelInterfaces = $disNonTunnel
Description = $desc
} | Format-List
'@
        $evidenceScripts['Insecure Resolution Protocols Enabled'] = @'
function Get-RegData { param($Path,$Name) (Get-ItemProperty -Path "Registry::$Path" -Name $Name -ErrorAction SilentlyContinue).$Name }

$llmnr = Get-RegData 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$nbt = Get-RegData 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType'
$mdns = Get-RegData 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS'

@(
[PSCustomObject]@{
Key='HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; Value='EnableMulticast'
Data= if ($null -ne $llmnr) { $llmnr } else { '(null)' }
Description= switch ($llmnr) {
0 {'Multicast name resolution (LLMNR) is disabled.'}
1 {'Multicast name resolution (LLMNR) is enabled.'}
default {'Multicast name resolution (LLMNR) is enabled (default).'} }
}
[PSCustomObject]@{
Key='HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'; Value='NodeType'
Data= if ($null -ne $nbt) { $nbt } else { '(null)' }
Description= switch ($nbt) {
1 {'The NetBIOS node type is B-node - Broadcast.'}
2 {'The NetBIOS node type is P-node - Point-to-point.'}
4 {'The NetBIOS node type is M-node - Mixed.'}
8 {'The NetBIOS node type is H-node - Hybrid.'}
default {'The NetBIOS node type is B-node (default) - Broadcast.'} }
}
[PSCustomObject]@{
Key='HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; Value='EnableMDNS'
Data= if ($null -ne $mdns) { $mdns } else { '(null)' }
Description= switch ($mdns) {
0 {'Multicast DNS (mDNS) is disabled.'}
1 {'Multicast DNS (mDNS) is enabled.'}
default {'Multicast DNS (mDNS) is enabled (default).'} }
}
) | Format-List Key, Value, Data, Description
'@
        $evidenceScripts['LAPS Not Configured'] = @'
$keys = @(
'HKLM:\Software\Microsoft\Policies\LAPS',
'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS',
'HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config',
'HKLM:\Software\Policies\Microsoft Services\AdmPwd'
)
foreach ($k in $keys) {
if (Test-Path $k) { "[$k]"; Get-ItemProperty $k | Select-Object * -ExcludeProperty PS* | Format-List }
else { "[$k] not present" }
}
'@
        $evidenceScripts['Lack of LSA Protection'] = @'
$key = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
$runAsPPL = (Get-ItemProperty -Path "Registry::$key" -Name 'RunAsPPL' -ErrorAction SilentlyContinue).RunAsPPL
$runAsPPLBoot = (Get-ItemProperty -Path "Registry::$key" -Name 'RunAsPPLBoot' -ErrorAction SilentlyContinue).RunAsPPLBoot
if ($null -eq $runAsPPL) { $runAsPPL = 0 }
if ($null -eq $runAsPPLBoot) { $runAsPPLBoot = 0 }

[PSCustomObject]@{
Key = $key
RunAsPPL = $runAsPPL
RunAsPPLBoot = $runAsPPLBoot
Description = if ($runAsPPL -ge 1) { 'LSA Protection is enabled.' } else { 'LSA Protection is not enabled.' }
} | Format-List
'@
        $evidenceScripts['PowerShell Security Features Not Configured'] = @'
function Get-PSFeature {
param($RelPath, $Name)
$u = (Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell$RelPath" -Name $Name -ErrorAction SilentlyContinue).$Name
if ($null -ne $u) { return $u }
(Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell$RelPath" -Name $Name -ErrorAction SilentlyContinue).$Name
}
function Get-PSModuleList {
foreach ($hive in 'HKCU','HKLM') {
$p = Get-ItemProperty "$hive`:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -ErrorAction SilentlyContinue
if ($p) { return (($p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name }) -join ', ') }
}
}

$enableScripts = Get-PSFeature '' 'EnableScripts'
$execPolicy = Get-PSFeature '' 'ExecutionPolicy'
$sbl = Get-PSFeature '\ScriptBlockLogging' 'EnableScriptBlockLogging'
$ml = Get-PSFeature '\ModuleLogging' 'EnableModuleLogging'
$mlList = Get-PSModuleList
$ts = Get-PSFeature '\Transcription' 'EnableTranscripting'
$tsDir = Get-PSFeature '\Transcription' 'OutputDirectory'

$desc = ""
if ([string]::IsNullOrEmpty($execPolicy)) { $desc += "No execution policy is enforced. " }
if ($execPolicy -eq "Unrestricted") { $desc += "All scripts are allowed to run. " }
if (-not $sbl) { $desc += "Script block logging is not enabled. " }
if (-not $ml) { $desc += "Module logging is not enabled. " }
if ([string]::IsNullOrEmpty($desc)) { $desc = "No particular issue was observed." }

[PSCustomObject]@{
EnableScripts = if ($null -ne $enableScripts) { [bool]$enableScripts } else { $null }
ExecutionPolicy = $execPolicy
ScriptBlockLoggingEnabled = if ($null -ne $sbl) { [bool]$sbl } else { $null }
ModuleLoggingEnabled = if ($null -ne $ml) { [bool]$ml } else { $null }
ModuleLoggingModuleList = $mlList
TranscriptionEnabled = if ($null -ne $ts) { [bool]$ts } else { $null }
TranscriptionDirectory = $tsDir
Description = $desc
} | Format-List
'@
        $evidenceScripts['SMB Signing Not Required'] = @'
$srv = Get-SmbServerConfiguration
$cli = Get-SmbClientConfiguration

$rows = @(
[PSCustomObject]@{
Role='Server'; Parameter='EnableSMB1Protocol'; Value=$srv.EnableSMB1Protocol; Expected='<False>'
Description = if ($srv.EnableSMB1Protocol) { 'The SMB1 protocol is enabled.' } else { 'The SMB1 protocol is disabled.' }
}
[PSCustomObject]@{
Role='Server'; Parameter='RequireSecuritySignature'; Value=$srv.RequireSecuritySignature; Expected='<True>'
Description = if ($srv.RequireSecuritySignature) { 'Security signature (SMB signing) is required.' } else { 'Security signature (SMB signing) is not required.' }
}
[PSCustomObject]@{
Role='Server'; Parameter='SmbServerNameHardeningLevel'; Value=$srv.SmbServerNameHardeningLevel; Expected='<1|2>'
Description = switch ($srv.SmbServerNameHardeningLevel) {
1 { 'Accept if provided by client. The SPN is validated by the SMB server if sent by the client.' }
2 { 'Required from client. The SPN must be sent by the client and is validated by the SMB server.' }
default { 'Off (default). An SPN does not need to be sent by the SMB client. It is not required or validated by the SMB server.' }
}
}
[PSCustomObject]@{
Role='Client'; Parameter='RequireSecuritySignature'; Value=$cli.RequireSecuritySignature; Expected='<True>'
Description = if ($cli.RequireSecuritySignature) { 'Security signature (SMB signing) is required.' } else { 'Security signature (SMB signing) is not required.' }
}
)
$rows | Format-List Role, Parameter, Value, Expected, Description
'@
        $evidenceScripts['USB Device Installation Restrictions Not Enforced'] = @'
$Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
$Settings = 'DenyDeviceClasses', 'DenyDeviceIDs', 'DenyInstanceIDs', 'DenyRemovableDevices', 'DenyUnspecified',
'AllowDenyLayered', 'AllowDeviceClasses', 'AllowDeviceIDs', 'AllowInstanceIDs'

$Policy = Get-ItemProperty -Path $Key -ErrorAction SilentlyContinue
$Results = foreach ($Name in $Settings) {
$Value = if ($Policy) { $Policy.$Name }
$State = if ($null -eq $Value) { 'Not Configured' } elseif ($Value -eq 0) { 'Disabled' } else { 'Enabled' }
$List = Get-ItemProperty -Path "$Key\$Name" -ErrorAction SilentlyContinue
$Entries = if ($List) { ($List.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Value }) -join '; ' }
New-Object PSObject -Property @{ Setting = $Name; State = $State; Entries = $Entries }
}

"Host: $env:COMPUTERNAME | User: $env:USERNAME | Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
"Policy key present: $(Test-Path $Key)"
($Results | Format-Table Setting, State, Entries -AutoSize | Out-String -Width 200).TrimEnd()
''

$NotSet = @($Results | Where-Object { $_.State -eq 'Not Configured' }).Count
$Deny = @($Results | Where-Object { $_.Setting -like 'Deny*' -and $_.State -eq 'Enabled' })
"Not Configured: $NotSet of $($Settings.Count) settings"
if ($Deny.Count -eq 0) { 'RESULT: No Deny policy is defined. USB device installation is not restricted.' }
else { 'RESULT: Deny policy defined (' + (($Deny | ForEach-Object { $_.Setting }) -join ', ') + '). Review the entries above.' }
'@
        $evidenceScripts['WPAD Enabled'] = @'
$ErrorActionPreference = "SilentlyContinue"
function Invoke-WPADProxyAutoConfigurationCheck {
    # from https://github.com/itm4n/PrivescCheck/blob/f29c7626359ea971299f2f3b0c84044481e22d0a/src/check/Configuration.ps1#L633
    [CmdletBinding()]
    param(
        [UInt32] $BaseSeverity
    )

    begin {
        $HostFilePath = Join-Path -Path $env:windir -ChildPath "System32\drivers\etc\hosts"

        $WinHttpAutoProxyServiceEnabledDescriptions = @(
            "The WinHTTP Web Proxy Auto-Discovery service is disabled.",
            "The WinHTTP Web Proxy Auto-Discovery service is not disabled."
        )

        $WpadHostEntryExistsDescriptions = @(
            "No 'wpad' entry was found in the 'hosts' file.",
            "A 'wpad' entry was found in the 'hosts' file."
        )

        $DisableWpadDescriptions = @(
            "WPAD is not disabled in the registry (HKLM).",
            "WPAD is disabled in the registry (HKLM)."
        )

        $AutoDetectDisabledDescriptions = @(
            "Proxy auto detection is not disabled in the registry (HKCU).",
            "Proxy auto detection is disabled in the registry (HKCU)."
        )
    }

    process {
        # Assume the configuration is vulnerable. We will check the different
        # remediation measures, and mark the configuration as "not vulnerable" as soon
        # as we find one implemented.
        $WpadVulnerable = $true
        $PacUrlVulnerable = $false

        # Is the service 'WinHttpAutoProxySvc' disabled?
        # Native Get-Service replaces the PrivescCheck-only helper.
        $WinHttpAutoProxyService = Get-Service -Name "WinHttpAutoProxySvc" -ErrorAction Stop
        $WinHttpAutoProxyServiceEnabled = $WinHttpAutoProxyService.StartType -ne "Disabled"
        if ($WpadVulnerable -and (-not $WinHttpAutoProxyServiceEnabled)) { $WpadVulnerable = $false }

        # Is there a "WPAD" entry in the "hosts" file, we don't care about the value,
        # but we should ensure the entry is not commented if one exists.
        $WpadHostEntries = Select-String -Pattern "wpad" -Path $HostFilePath | Where-Object { $_.Line -notmatch "^\s*#.*$" }
        $WpadHostEntryExists = $null -ne $WpadHostEntries
        if ($WpadVulnerable -and ($WpadHostEntryExists)) { $WpadVulnerable = $false }

        # Check if the following registry values are configured.
        $DisableWpadRegKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp"
        $DisableWpadRegValue = "DisableWpad"
        $DisableWpadRegData = (Get-ItemProperty -Path ($DisableWpadRegKey.Replace('HKLM\','HKLM:\')) -Name $DisableWpadRegValue -ErrorAction SilentlyContinue).$DisableWpadRegValue
        $WpadDisabled = $DisableWpadRegData -eq 1

        $AutoDetectRegKey = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
        $AutoDetectRegValue = "AutoDetect"
        $AutoDetectRegData = (Get-ItemProperty -Path ($AutoDetectRegKey.Replace('HKCU\','HKCU:\')) -Name $AutoDetectRegValue -ErrorAction SilentlyContinue).$AutoDetectRegValue
        $AutoDetectDisabled = $AutoDetectRegData -eq 0
        if ($WpadVulnerable -and ($WpadDisabled -and $AutoDetectDisabled)) { $WpadVulnerable = $false }

        # Check if an PAC URL is configure in the machine
        $MachineAutoConfigUrlRegKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
        $MachineAutoConfigUrlRegValue = "AutoConfigURL"
        $MachineAutoConfigUrlRegData = (Get-ItemProperty -Path ($MachineAutoConfigUrlRegKey.Replace('HKLM\','HKLM:\')) -Name $MachineAutoConfigUrlRegValue -ErrorAction SilentlyContinue).$MachineAutoConfigUrlRegValue
        if ((-not $PacUrlVulnerable) -and ($MachineAutoConfigUrlRegData -like "http://*")) { $PacUrlVulnerable = $true }

        $UserAutoConfigUrlRegKey = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
        $UserAutoConfigUrlRegValue = "AutoConfigURL"
        $UserAutoConfigUrlRegData = (Get-ItemProperty -Path ($UserAutoConfigUrlRegKey.Replace('HKCU\','HKCU:\')) -Name $UserAutoConfigUrlRegValue -ErrorAction SilentlyContinue).$UserAutoConfigUrlRegValue
        if ((-not $PacUrlVulnerable) -and ($UserAutoConfigUrlRegData -like "http://*")) { $PacUrlVulnerable = $true }

        $Result = New-Object -TypeName PSObject
        $Result | Add-Member -MemberType "NoteProperty" -Name "WinHttpAutoProxyServiceStartMode" -Value $WinHttpAutoProxyService.StartType
        $Result | Add-Member -MemberType "NoteProperty" -Name "WinHttpAutoProxyServiceEnabled" -Value $WinHttpAutoProxyServiceEnabled
        $Result | Add-Member -MemberType "NoteProperty" -Name "WinHttpAutoProxyServiceDescription" -Value $WinHttpAutoProxyServiceEnabledDescriptions[[UInt32]$WinHttpAutoProxyServiceEnabled]

        $Result | Add-Member -MemberType "NoteProperty" -Name "WpadHostEntry" -Value $(if ($WpadHostEntryExists) { $WpadHostEntries[0].Line } else { "(null)" })
        $Result | Add-Member -MemberType "NoteProperty" -Name "WpadHostEntryExists" -Value $WpadHostEntryExists
        $Result | Add-Member -MemberType "NoteProperty" -Name "WpadHostEntryDescription" -Value $WpadHostEntryExistsDescriptions[[UInt32]$WpadHostEntryExists]

        $Result | Add-Member -MemberType "NoteProperty" -Name "DisableWpadKey" -Value $DisableWpadRegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "DisableWpadValue" -Value $DisableWpadRegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "DisableWpadData" -Value $(if ($null -ne $DisableWpadRegData) { $DisableWpadRegData } else { "(null)" })
        $Result | Add-Member -MemberType "NoteProperty" -Name "DisableWpadDescription" -Value $DisableWpadDescriptions[[UInt32]$WpadDisabled]

        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoDetectKey" -Value $AutoDetectRegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoDetectValue" -Value $AutoDetectRegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoDetectData" -Value $(if ($null -ne $AutoDetectRegData) { $AutoDetectRegData } else { "(null)" })
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoDetectDescription" -Value $AutoDetectDisabledDescriptions[[UInt32]$AutoDetectDisabled]

        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlMachineKey" -Value $MachineAutoConfigUrlRegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlMachineValue" -Value $MachineAutoConfigUrlRegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlMachineData" -Value $(if ($null -ne $MachineAutoConfigUrlRegData) { $MachineAutoConfigUrlRegData } else { "(null)" })

        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlUserKey" -Value $UserAutoConfigUrlRegKey
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlUserValue" -Value $UserAutoConfigUrlRegValue
        $Result | Add-Member -MemberType "NoteProperty" -Name "AutoConfigUrlUserData" -Value $(if ($null -ne $UserAutoConfigUrlRegData) { $UserAutoConfigUrlRegData } else { "(null)" })

        $Vulnerable = $WpadVulnerable -or $PacUrlVulnerable

        $CheckResult = New-Object -TypeName PSObject
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Result" -Value $Result
        # Use numeric zero instead of the PrivescCheck-only SeverityLevel enum.
        $CheckResult | Add-Member -MemberType "NoteProperty" -Name "Severity" -Value $(if ($Vulnerable) { $BaseSeverity } else { 0 })
        $CheckResult
    }
}

Invoke-WPADProxyAutoConfigurationCheck | Select-Object -ExpandProperty Result | Format-List
'@
        $evidenceScripts['Writable Service Registry Subkeys'] = @'
# Standalone evidence variant of the consolidated read-only ACL audit.
# Inspects service roots and immediate non-driver service subkeys.
# Allow ACE matches are not proof of effective access.
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$aclRows = New-Object 'System.Collections.Generic.List[object]'
$aclErrors = New-Object 'System.Collections.Generic.List[object]'
function Read-Reg {
    param([string]$Path, [string]$Name)
    try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return $null }
    try { $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $key.Close() }
}

function Add-AclError {
    param([string]$Path,[string]$Operation,$Record)
    [void]$aclErrors.Add([pscustomobject][ordered]@{Computer=$env:COMPUTERNAME;Key=$Path;Operation=$Operation;Error=$Record.Exception.Message})
}
function Inspect-ServiceAcl {
    param([string]$Path,[string]$Service,[string]$Scope)
    try {
        $acl=Get-Acl -LiteralPath $Path
        $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
        foreach ($ace in $rules) {
            if ($ace.AccessControlType -ne 'Allow') {continue}
            if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) {continue}
            $sid=$ace.IdentityReference.Value
            if (-not $auditSids.ContainsKey($sid)) {continue}
            $mask=[int64]$ace.RegistryRights
            $matched=@($rights.Keys | Where-Object {($mask -band $rights[$_]) -ne 0})
            if (-not $matched.Count) {continue}
            [void]$aclRows.Add([pscustomobject][ordered]@{
                Computer=$env:COMPUTERNAME;Service=$Service;Scope=$Scope;Key=$Path
                SID=$sid;Principal=$auditSids[$sid];Rights=($matched -join ', ')
                Inherited=$ace.IsInherited;Assessment='Potential permission; review effective access'
            })
        }
        return $true
    } catch { Add-AclError $Path 'Read ACL' $_; return $false }
}

$auditSids=@{'S-1-1-0'='Everyone';'S-1-5-11'='Authenticated Users';'S-1-5-32-545'='BUILTIN Users';'S-1-5-32-546'='BUILTIN Guests';'S-1-5-4'='Interactive'}
if (-not $elevated) {
    foreach ($sid in @($identity.User)+@($identity.Groups)) {
        $s=$sid.Value
        if (-not $auditSids.ContainsKey($s)) {$auditSids[$s]='Current user/group'}
    }
}
$rights=[ordered]@{SetValue=2;CreateSubKey=4;Delete=65536;WriteDACL=262144;WriteOwner=524288;GenericAll=268435456;GenericWrite=1073741824}
$root='HKLM:\SYSTEM\CurrentControlSet\Services'
$services=@(Get-ChildItem -LiteralPath $root)
$attempted=0;$readable=0;$drivers=0
foreach ($svc in $services) {
    $p=$svc.PSPath;$name=$svc.PSChildName
    try {
        $type=Read-Reg $p 'Type'
        if ($null -ne $type -and ($type -band 15)) {$drivers++;continue}
    } catch { Add-AclError $p 'Read service type' $_ }
    $attempted++
    if (Inspect-ServiceAcl $p $name 'Root') {$readable++}
    try { $children=@(Get-ChildItem -LiteralPath $p) }
    catch { Add-AclError $p 'Enumerate subkeys' $_;continue }
    foreach ($child in $children) {
        $attempted++
        if (Inspect-ServiceAcl $child.PSPath $name 'Subkey') {$readable++}
    }
}
$state=if ($aclRows.Count) {'Review'} elseif ($aclErrors.Count -or -not $attempted) {'Unknown'} else {'Pass'}

'========== SERVICE REGISTRY ACL AUDIT =========='
[pscustomobject]@{
    Host = $env:COMPUTERNAME
    User = $identity.Name
    Elevated = $elevated
    ServicesFound = $services.Count
    DriversSkipped = $drivers
    ACLsAttempted = $attempted
    ACLsReadable = $readable
    TotalErrors = $aclErrors.Count
    MatchingACEs = $aclRows.Count
} | Format-List
if ($aclRows.Count) {
    '========== PERMISSION OBSERVATIONS =========='
    $aclRows | Format-List
}
if ($aclErrors.Count) {
    '========== ENUMERATION ERRORS =========='
    $aclErrors | Format-List
}
if ($state -eq 'Review') { 'RESULT: Potentially excessive permissions identified; review effective access.' }
elseif ($state -eq 'Unknown') { 'RESULT: INCONCLUSIVE - enumeration incomplete.' }
else { 'RESULT: No matching write-class Allow ACEs found in the assessed scope.' }
'@
        $evidenceScripts['Test bulk enumeration outside the function'] = @'
foreach ($Name in $Root.GetSubKeyNames()) {

    $Key = $null

    try {
        $Key = $Root.OpenSubKey($Name)

        if ($null -eq $Key) {
            Write-Warning "Unable to open: $Name"
            continue
        }

        $Acl = $Key.GetAccessControl()

        Write-Host "OK: $Name" -ForegroundColor Green
    }
    catch {
        Write-Host "FAILED: $Name" -ForegroundColor Red
        Write-Host $_.Exception.Message
    }
    finally {
        if ($null -ne $Key) {
            $Key.Close()
        }
    }
}

$Root.Close()
'@

        $sourceOnly = 'Test bulk enumeration outside the function'
        $dateAndHost = @'
Get-Date -Format 'dd MMMM yyyy HH:mm:ss'
$env:COMPUTERNAME
'@
        $utf8 = New-Object System.Text.UTF8Encoding($true)
        foreach ($entry in $evidenceScripts.GetEnumerator()) {
            $name = $entry.Key
            $textPath = Join-Path $folder.FullName ($name + '.txt')
            if ($name -eq $sourceOnly) {
                $document = "========== RAW SCRIPT ==========`r`n`r`n" + $entry.Value + "`r`n`r`n========== OUTPUT ==========`r`n`r`nNot executed: source-only test harness requiring an initialized `$Root.`r`n"
            } else {
                # This is the actual script text passed to the PowerShell engine.
                $source = $dateAndHost + "`r`n`r`n" + $entry.Value
                Write-Host "Capturing text evidence: $name" -ForegroundColor Cyan
                if ($SkipServiceAcl -and $name -eq 'Writable Service Registry Subkeys') {
                    $output = '[Skipped by -SkipServiceAcl; no execution output.]'
                } else {
                    try {
                        $block = [scriptblock]::Create($source)
                        # Merge redirectable streams, including Write-Host (information stream in PS 5.1).
                        # Preserve formatting records until Out-String renders complete console text.
                        $output = & {
                            $ErrorActionPreference = 'Continue'
                            try { & $block }
                            catch { $_ }
                        } *>&1 | Out-String -Width $EvidenceWidth
                    } catch { $output = $_ | Out-String -Width $EvidenceWidth }
                    if ([string]::IsNullOrEmpty($output)) { $output = '[No output]' }
                }
                $document = "========== RAW SCRIPT ==========`r`n`r`n" + $source + "`r`n`r`n========== RAW OUTPUT ==========`r`n`r`n" + $output
            }
            [IO.File]::WriteAllText($textPath, $document, $utf8)
        }

        Write-Host "Reports: $($folder.FullName) (12 CSVs + 12 TXTs + JSON)" -ForegroundColor Cyan
    }
    if ($PassThru) { $results.ToArray() }
}
