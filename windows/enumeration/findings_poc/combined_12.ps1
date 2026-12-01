#requires -Version 5.1
#requires -PSEdition Desktop
<#
.SYNOPSIS
    Read-only local Windows security configuration audit.
.DESCRIPTION
    Based on the checks in demetae/cyhoeddus/windows/enumeration/findings_poc.
    WPAD coverage informed by itm4n/PrivescCheck (commit 9355db9).
    No configuration changes, credential collection, network probes or automatic elevation.
    Pass/Fail refer to the stated audit baseline, not proof of exploitability.
    Review = context-dependent or configuration-only; Unknown = unable to assess.
    Exports 11 finding-category CSVs, one consolidated CSV and one JSON report
    into a timestamped subdirectory. Service ACL evidence and errors share one CSV.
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
    [switch]$PassThru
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

    function Read-Reg {
        param([string]$Path, [string]$Name)
        try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { return $null }
        try { $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
        finally { $key.Close() }
    }
    function Read-RegList {
        param([string]$Path)
        try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { return }
        try { foreach ($name in $key.GetValueNames()) { $key.GetValue($name) } }
        finally { $key.Close() }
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
            $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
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
        $adapters=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description,TcpipNetbiosOptions)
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
            $os=Get-CimInstance Win32_OperatingSystem
            $event=Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Wininit';Id=12;StartTime=$os.LastBootUpTime} -MaxEvents 1
            if ($event) {$ev.Event12=$event.TimeCreated.ToString('o');$state='Pass'}
        } catch {$ev.EventQuery=$_.Exception.Message}
        if ($state -ne 'Pass' -and $v -eq 0) {$state='Fail'}
        Add-Result 'WIN-06' 'LSA protection' $state 'LSASS protected-process startup confirmed' $ev 'Missing setting/event is not proof of disabled protection; automatic enablement and UEFI state vary.'
    }
    Invoke-Check 'WIN-07A' 'PowerShell script execution policy' {
        $enabled=Read-PSPolicy '' 'EnableScripts'; $policy=Read-PSPolicy '' 'ExecutionPolicy'
        $all=@(Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy)
        Add-Result 'WIN-07A' 'PowerShell script execution policy' 'Review' 'Approved enterprise execution policy' @{EnableScripts=$enabled;Policy=$policy;Effective=(Get-ExecutionPolicy);Scopes=$all} 'Execution policy is not a security boundary. Machine policy precedes user policy.'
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
            $cfg=& $spec.Cmd; $value=$cfg.($spec.Property)
            Add-Result $spec.Id $spec.Name (Test-Expected $value $spec.Expected) "$($spec.Property)=$($spec.Expected)" @{Value=$value;Property=$spec.Property} 'Local SMB configuration.'
        }
    }
    Invoke-Check 'WIN-08D' 'SMB server name hardening' {
        $v=(Get-SmbServerConfiguration).SmbServerNameHardeningLevel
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
        $hosts=@(Get-Content -LiteralPath "$env:windir\System32\drivers\etc\hosts" | ForEach-Object {($_ -split '#',2)[0].Trim()} | Where-Object {$_ -match '(?i)^\S+\s+.*(?:\s|^)wpad(?:\s|$)' -or $_ -match '(?i)^\S+\s+wpad(?:\s|$)'})
        $blob=Read-Reg "HKCU:\$base\Connections" 'DefaultConnectionSettings'
        $flag=if ($null -ne $blob -and $blob.Length -gt 8) {[bool]($blob[8] -band 8)} else {$null}
        Add-Result 'WIN-10A' 'WPAD configuration' 'Review' 'Automatic discovery disabled where not needed' @{DisableWpad=$disable;UserAutoDetect=$auto;ConnectionAutoDetect=$flag;ServiceStart=$start;HostsEntries=$hosts} 'WinHTTP and user proxy configuration differ; hosts entries are not proof of mitigation. No network requests made.'
    }
    Invoke-Check 'WIN-10B' 'Proxy auto-configuration transport' {
        $p='SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
        $schemes=@(foreach ($h in @('HKLM','HKCU')) { $v=Read-Reg "$($h):\$p" 'AutoConfigURL'; $scheme=if ($v -match '^([a-z][a-z0-9+.-]*):') {$Matches[1]} elseif ($v) {'Unknown'} else {'NotConfigured'}; [pscustomobject]@{Hive=$h;Scheme=$scheme} })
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
            Export-AuditCsv $rows (Join-Path $folder.FullName ($categories[$id]+'.csv')) $header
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
        )
        $serviceHeader='"RecordType","Computer","User","Time","Id","Check","Status","Expected","Evidence","Note","Service","Scope","Key","SID","Principal","Rights","Inherited","Assessment","Operation","Error"'
        Export-AuditCsv $serviceRows (Join-Path $folder.FullName 'Writable Service Registry Subkeys.csv') $serviceHeader
        $structured=@($results | ForEach-Object {
            [pscustomobject]@{Computer=$_.Computer;User=$_.User;Time=$_.Time;Id=$_.Id;Check=$_.Check;Status=$_.Status;Expected=$_.Expected;Evidence=(ConvertFrom-Json -InputObject $_.Evidence);Note=$_.Note}
        })
        $report=[ordered]@{Computer=$env:COMPUTERNAME;User=$identity.Name;Time=$stamp.ToString('o');Elevated=$elevated;Findings=$structured;ServiceRegistryPermissions=@($aclRows.ToArray());ServiceRegistryErrors=@($aclErrors.ToArray())}
        $report | ConvertTo-Json -Depth 12 | Out-File -LiteralPath (Join-Path $folder.FullName 'Windows-Audit.json') -Encoding UTF8 -NoClobber
        Write-Host "Reports: $($folder.FullName) (12 CSVs + JSON)" -ForegroundColor Cyan
    }
    if ($PassThru) { $results.ToArray() }
}
