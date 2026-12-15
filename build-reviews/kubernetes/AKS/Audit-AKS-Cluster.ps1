#Requires -Version 5.1
<#
Read-only Azure Kubernetes Service (AKS) cluster configuration audit, producing a CSV report.
Default All audits L1 and L2. Level1 audits L1 only; Level2 includes L1 and L2.
Covers AKS clusters on the Base SKU (Free, Standard or Premium tier). AKS Automatic clusters are not supported.
The audit checks configuration, not operational enforcement; unresolved results require manual review.

Run in Windows PowerShell 5.1 or PowerShell 7 on a host that has kubectl and the Azure CLI (az), is signed in to both,
and can reach the cluster API server. For a private cluster that is normally the jump box.

Read-only: the script runs 'az ... show', 'az ... list', 'kubectl get', 'kubectl version' and 'kubectl config view' only.
It does not create, change or delete anything and does not start debug or privileged pods. Secrets and ConfigMaps are
listed in kubectl's table form only (name, type and item count), so their contents are never requested.

Parameter -ResourceGroup, -ClusterName
    The AKS cluster to audit. Required unless -Scope Kubernetes or -AksConfigPath is used.

Parameter -Subscription
    Subscription name or ID. When omitted, the current az subscription is used.

Parameter -KubeContext
    kubectl context to use. When omitted, the current context is used.

Parameter -Scope
    All (default) runs the Azure and Kubernetes checks. Azure runs only the checks answered by az, for example from
    Cloud Shell. Kubernetes runs only the checks answered by kubectl, for example from a jump box without az.

Parameter -AksConfigPath
    Path to a saved copy of 'az aks show -g <rg> -n <cluster> -o json' (full output, without --query). Lets the
    cluster property checks run on a host where az is not available.

Parameter -NodeScope
    All (default) reads the live kubelet configuration of every node. OnePerPool reads one node per node pool.

Parameter -SystemNamespace
    Namespaces treated as platform-managed. Their pods are counted separately from workload namespaces.

Parameter -OutputPath
    CSV path in an existing directory. When omitted, a timestamped filename is created in the current directory.

.EXAMPLE
    & '.\Audit-AKS-Cluster.ps1' -ResourceGroup 'rg-prod' -ClusterName 'aks-prod'

.EXAMPLE
    & '.\Audit-AKS-Cluster.ps1' -Scope Kubernetes -KubeContext 'aks-prod' -AksConfigPath '.\aks-show_aks-prod.json'
#>

param(
    [string]$ResourceGroup = '',
    [string]$ClusterName = '',
    [string]$Subscription = '',
    [string]$KubeContext = '',
    [ValidateSet('All','Azure','Kubernetes')][string]$Scope = 'All',
    [string]$AksConfigPath = '',
    [ValidateSet('All','Level1','Level2')][string]$Profile = 'All',
    [ValidateSet('All','OnePerPool')][string]$NodeScope = 'All',
    [string[]]$SystemNamespace = @('kube-system','kube-public','kube-node-lease','gatekeeper-system','azure-arc','calico-system','tigera-operator','app-routing-system','aks-istio-system','aks-istio-ingress','aks-istio-egress','azure-extensions-usage-system'),
    [string]$OutputPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -eq 6) { throw 'Use Windows PowerShell 5.1 or PowerShell 7 or later.' }
$useAzure = $Scope -in 'All','Azure'
$useKube = $Scope -in 'All','Kubernetes'
$runUtc = [DateTime]::UtcNow.ToString('o')
$scriptRevision = 'AKS-1'

# ---------------------------------------------------------------------------------------------------------------------
# Process, JSON and data helpers
# ---------------------------------------------------------------------------------------------------------------------
function Resolve-Tool {
    param([string]$Name)
    $command = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $command) { return '' }
    return [string]$command.Path
}
function ConvertTo-NativeArgument {
    param([string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    $escaped = ($Value -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}
function Invoke-Tool {
    # Runs a native command without a shell and captures its output. Standard input is closed so that nothing can prompt.
    param([string]$Path, [string[]]$Arguments, [int]$TimeoutSeconds = 300)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    if ($null -ne [System.Diagnostics.ProcessStartInfo].GetProperty('ArgumentList')) {
        foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    } else {
        $info.Arguments = (@($Arguments | ForEach-Object { ConvertTo-NativeArgument $_ }) -join ' ')
    }
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    try {
        [void]$process.Start()
        $process.StandardInput.Close()
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            return [pscustomobject]@{ExitCode=-1; StdOut=''; StdErr=('Timed out after {0} seconds.' -f $TimeoutSeconds)}
        }
        $process.WaitForExit()
        return [pscustomobject]@{ExitCode=$process.ExitCode; StdOut=[string]$outTask.Result; StdErr=[string]$errTask.Result}
    } finally {
        $process.Dispose()
    }
}
function ConvertFrom-JsonData {
    # Returns dictionaries and arrays. Keys stay case-sensitive, and large documents are accepted on PowerShell 5.1.
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        return ,(ConvertFrom-Json -InputObject $Text -AsHashtable -NoEnumerate)
    }
    Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 512
    return ,($serializer.DeserializeObject($Text))
}
function Get-Value {
    # StrictMode-safe path lookup. Path segments are passed separately because Kubernetes label keys contain dots.
    param($Object, [string[]]$Path)
    $current = $Object
    foreach ($segment in $Path) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) {
            if ($current.ContainsKey($segment)) { $current = $current[$segment]; continue }
            $match = $null
            foreach ($key in @($current.Keys)) { if ([string]$key -ieq $segment) { $match = $key; break } }
            if ($null -eq $match) { return $null }
            $current = $current[$match]
        } else {
            $property = $current.PSObject.Properties[$segment]
            if ($null -eq $property) { return $null }
            $current = $property.Value
        }
    }
    return ,$current
}
function Get-List {
    # Emits the items of a list one at a time (nothing for an absent or empty list). Wrap the call in @() to get an array.
    param($Object, [string[]]$Path = @())
    $value = $Object
    if ($Path.Count -gt 0) { $value = Get-Value $Object $Path }
    if ($null -eq $value) { return }
    if ($value -is [string] -or $value -is [System.Collections.IDictionary]) { return $value }
    foreach ($item in $value) { if ($null -ne $item) { $item } }
}
function Test-HasKey {
    param($Object, [string[]]$Path)
    $parent = if ($Path.Count -gt 1) { Get-Value $Object $Path[0..($Path.Count - 2)] } else { $Object }
    if ($parent -isnot [System.Collections.IDictionary]) { return $false }
    foreach ($key in @($parent.Keys)) { if ([string]$key -ieq $Path[-1]) { return $true } }
    return $false
}
function Get-FirstLine {
    param([string]$Text)
    $lines = @(([string]$Text -split "`r?`n") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -eq 0) { return '' }
    $line = $lines[0].Trim()
    if ($line.Length -gt 400) { $line = $line.Substring(0, 400) + '...' }
    return $line
}
function Format-Evidence {
    param($Value)
    if ($null -eq $Value) { return '<absent>' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [array]) { return (($Value | ForEach-Object { [string]$_ }) -join ' | ') }
    return [string]$Value
}
function Format-Items {
    # Sorted, de-duplicated and capped so that a single cell stays readable in a spreadsheet.
    param([object[]]$Items, [int]$Max = 30)
    $unique = @($Items | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    if ($unique.Count -eq 0) { return '<none>' }
    if ($unique.Count -le $Max) { return ($unique -join ' | ') }
    return (($unique[0..($Max - 1)] -join ' | ') + (' | (+{0} more)' -f ($unique.Count - $Max)))
}
function ConvertTo-SafeCsvCell {
    param($Value)
    if ($Value -isnot [string]) { return $Value }
    if ($Value -match '^\s*[\t\r\n]') { return "'" + $Value }
    if ($Value -match '^\s*[\uFF1D\uFF0B\uFF0D\uFF20]') { return "'" + $Value }
    if ($Value -match '^\s*[=+@]') { return "'" + $Value }
    if ($Value -match '^\s*-') {
        $number = [double]0
        $isNumber = [double]::TryParse($Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number)
        if (-not $isNumber -or [double]::IsNaN($number) -or [double]::IsInfinity($number)) { return "'" + $Value }
    }
    return $Value
}
function Stop-Unresolved {
    # Raised when evidence could not be collected. The main loop records these as Unknown, not as Error.
    param([string]$Message)
    throw ('UNRESOLVED: ' + $Message)
}

# ---------------------------------------------------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------------------------------------------------
$azPath = ''; $kubectlPath = ''
if ($useAzure) {
    $azPath = Resolve-Tool 'az'
    if (-not $azPath -and $Scope -eq 'Azure') { throw 'The Azure CLI (az) was not found on PATH.' }
    if (-not $azPath -and -not $AksConfigPath) {
        throw "The Azure CLI (az) was not found on PATH. Install it, or run with -Scope Kubernetes (optionally with -AksConfigPath)."
    }
}
if ($useKube) {
    $kubectlPath = Resolve-Tool 'kubectl'
    if (-not $kubectlPath) { throw 'kubectl was not found on PATH. Install it, or run with -Scope Azure.' }
}

function Invoke-AzJson {
    param([string[]]$Arguments)
    $display = 'az ' + ($Arguments -join ' ')
    if (-not $azPath) { return [pscustomobject]@{Ok=$false; Data=$null; Error='az is not available in this run.'; Command=$display} }
    $all = @($Arguments) + @('--only-show-errors','--output','json')
    if ($Subscription) { $all += @('--subscription', $Subscription) }
    $result = Invoke-Tool $azPath $all
    if ($result.ExitCode -ne 0) {
        return [pscustomobject]@{Ok=$false; Data=$null; Error=(Get-FirstLine $result.StdErr); Command=$display}
    }
    try { $data = ConvertFrom-JsonData $result.StdOut }
    catch { return [pscustomobject]@{Ok=$false; Data=$null; Error=('Output was not valid JSON: ' + $_.Exception.Message); Command=$display} }
    return [pscustomobject]@{Ok=$true; Data=$data; Error=''; Command=$display}
}
function Invoke-Kube {
    param([string[]]$Arguments, [int]$TimeoutSeconds = 300)
    $all = @()
    if ($KubeContext) { $all += @('--context', $KubeContext) }
    $all += @($Arguments)
    return (Invoke-Tool $kubectlPath $all $TimeoutSeconds)
}
$kubeCache = @{}
function Get-KubeList {
    # Cached 'kubectl get <resource> -o json'. A resource type the cluster does not serve is returned as an empty list.
    param([string]$Resource, [string]$Namespace = '')
    $cacheKey = $Resource + '|' + $Namespace
    if ($kubeCache.ContainsKey($cacheKey)) { return $kubeCache[$cacheKey] }
    $arguments = @('get', $Resource)
    if ($Namespace) { $arguments += @('--namespace', $Namespace) } else { $arguments += '--all-namespaces' }
    $arguments += @('--output', 'json', '--request-timeout=120s')
    $display = 'kubectl ' + ($arguments -join ' ')
    $result = Invoke-Kube $arguments
    $record = $null
    if ($result.ExitCode -ne 0) {
        if ($result.StdErr -match "doesn't have a resource type") {
            $record = [pscustomobject]@{Ok=$true; Items=@(); Missing=$true; Error=''; Command=$display}
        } else {
            $record = [pscustomobject]@{Ok=$false; Items=@(); Missing=$false; Error=(Get-FirstLine $result.StdErr); Command=$display}
        }
    } else {
        try {
            $data = ConvertFrom-JsonData $result.StdOut
            $record = [pscustomobject]@{Ok=$true; Items=@(Get-List $data 'items'); Missing=$false; Error=''; Command=$display}
        } catch {
            $record = [pscustomobject]@{Ok=$false; Items=@(); Missing=$false; Error=('Output was not valid JSON: ' + $_.Exception.Message); Command=$display}
        }
    }
    $kubeCache[$cacheKey] = $record
    return $record
}
function Get-KubeItems {
    # Emits the items one at a time. Wrap the call in @() to get an array.
    param([string]$Resource, [string]$Namespace = '')
    $record = Get-KubeList $Resource $Namespace
    if (-not $record.Ok) { Stop-Unresolved ('{0} failed: {1}' -f $record.Command, $record.Error) }
    foreach ($item in $record.Items) { $item }
}
function Get-KubeTable {
    # kubectl's default table output, used where object contents must not be requested (Secrets and ConfigMaps).
    # The API server builds the table, so only the listed columns and object metadata are returned.
    param([string]$Resource, [string]$Namespace = '')
    $arguments = @('get', $Resource)
    if ($Namespace) { $arguments += @('--namespace', $Namespace) } else { $arguments += '--all-namespaces' }
    $arguments += @('--no-headers', '--request-timeout=120s')
    $result = Invoke-Kube $arguments
    if ($result.ExitCode -ne 0) {
        return [pscustomobject]@{Ok=$false; Rows=@(); Error=(Get-FirstLine $result.StdErr)}
    }
    $tableRows = @(($result.StdOut -split "`r?`n") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { ,@($_.Trim() -split '\s+') })
    return [pscustomobject]@{Ok=$true; Rows=$tableRows; Error=''}
}

$aks = $null; $aksError = ''; $aksSource = ''
$account = $null
if ($AksConfigPath) {
    $resolvedConfig = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AksConfigPath)
    if (-not [IO.File]::Exists($resolvedConfig)) { throw 'AksConfigPath does not exist.' }
    $aks = ConvertFrom-JsonData ([IO.File]::ReadAllText($resolvedConfig))
    if ($aks -isnot [System.Collections.IDictionary] -or -not (Test-HasKey $aks @('agentPoolProfiles'))) {
        throw "AksConfigPath must hold the full output of 'az aks show -o json' (without --query)."
    }
    $aksSource = 'Saved az aks show output: ' + [IO.Path]::GetFileName($resolvedConfig)
    if (-not $ClusterName) { $ClusterName = [string](Get-Value $aks 'name') }
    if (-not $ResourceGroup) { $ResourceGroup = [string](Get-Value $aks 'resourceGroup') }
} elseif ($useAzure) {
    if (-not $ResourceGroup -or -not $ClusterName) { throw 'Supply -ResourceGroup and -ClusterName (or -AksConfigPath, or -Scope Kubernetes).' }
    $show = Invoke-AzJson @('aks', 'show', '--resource-group', $ResourceGroup, '--name', $ClusterName)
    if (-not $show.Ok) { throw ('az aks show failed. Check az login, the subscription and the cluster name. ' + $show.Error) }
    $aks = $show.Data
    $aksSource = $show.Command
}
if ($useAzure -and $azPath) {
    $accountResult = Invoke-AzJson @('account', 'show')
    if ($accountResult.Ok) { $account = $accountResult.Data }
}
if ($null -ne $aks -and [string](Get-Value $aks 'sku','name') -ieq 'Automatic') {
    throw 'This audit targets AKS clusters on the Base SKU. The cluster reports the Automatic SKU.'
}
$clusterId = [string](Get-Value $aks 'id')
$subscriptionDisplay = ''
if ($clusterId -match '^/subscriptions/([^/]+)/') { $subscriptionDisplay = $Matches[1] }
elseif ($null -ne $account) { $subscriptionDisplay = [string](Get-Value $account 'id') }

$kubeContextName = ''; $kubeServer = ''; $kubeVersion = ''; $contextWarning = ''
if ($useKube) {
    $versionResult = Invoke-Kube @('version', '--output', 'json', '--request-timeout=60s') 120
    $versionData = $null
    try { $versionData = ConvertFrom-JsonData $versionResult.StdOut } catch { $versionData = $null }
    $kubeVersion = [string](Get-Value $versionData 'serverVersion','gitVersion')
    if (-not $kubeVersion) {
        throw ('kubectl could not read the server version, so the cluster API is not reachable with the current credentials. If the cluster uses Microsoft Entra sign-in, run a kubectl command interactively first to complete it. ' + (Get-FirstLine $versionResult.StdErr))
    }
    $viewResult = Invoke-Kube @('config', 'view', '--minify', '--output', 'json') 60
    if ($viewResult.ExitCode -eq 0) {
        try {
            $view = ConvertFrom-JsonData $viewResult.StdOut
            $kubeContextName = [string](Get-Value $view 'current-context')
            $firstCluster = @(Get-List $view 'clusters') | Select-Object -First 1
            $kubeServer = [string](Get-Value $firstCluster 'cluster','server')
        } catch { $kubeContextName = '' }
    }
    if (-not $ClusterName) { $ClusterName = if ($kubeContextName) { $kubeContextName } else { 'cluster' } }
    if ($null -ne $aks -and $kubeServer) {
        $serverHost = ''
        try { $serverHost = ([Uri]$kubeServer).Host } catch { $serverHost = '' }
        $expectedHosts = @(@((Get-Value $aks 'fqdn'), (Get-Value $aks 'privateFqdn'), (Get-Value $aks 'azurePortalFqdn')) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        if ($serverHost -and $expectedHosts.Count -gt 0 -and ($expectedHosts -inotcontains $serverHost)) {
            $contextWarning = ("kubectl context '{0}' points at {1}, which is not one of this cluster's API server names ({2}). Confirm the context belongs to this cluster." -f $kubeContextName, $serverHost, ($expectedHosts -join ', '))
            Write-Warning $contextWarning
        }
    }
}
if (-not $kubeVersion -and $null -ne $aks) { $kubeVersion = [string](Get-Value $aks 'kubernetesVersion') }
if (-not $ClusterName) { $ClusterName = 'cluster' }

if (-not $OutputPath) {
    $safeName = ($ClusterName -replace '[^A-Za-z0-9._-]', '_')
    $OutputPath = Join-Path (Get-Location).Path ('AKS-Audit-{0}-{1}.csv' -f $safeName, (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$csvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($csvPath) -ine '.csv') { throw 'OutputPath must end in .csv.' }
if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($csvPath))) { throw 'The output directory must already exist.' }
if ([IO.File]::Exists($csvPath) -or [IO.Directory]::Exists($csvPath)) { throw 'OutputPath already exists. Choose a new filename.' }

# ---------------------------------------------------------------------------------------------------------------------
# Check catalogue
# Source: AzureCluster = answered from 'az aks show'; AzureApi = needs further az calls; Kubernetes = kubectl; Node = on-node.
# ---------------------------------------------------------------------------------------------------------------------
$catalog = @'
[
{"Id":"AKS_0001","Profile":"L1","Assessment":"Manual","Source":"AzureApi","Kind":"DiagnosticSettings","Locator":"","Area":"Control plane logging","AuditCheck":"Control plane resource logs are routed to a log destination","Expected":"A diagnostic setting sends API server, audit and controller manager logs to Log Analytics, Storage or Event Hubs","Steps":"az monitor diagnostic-settings list --resource {CLUSTER_ID}\n\nRead the enabled log categories and the destination of each setting.","CheckType":"Azure CLI (read)","Rationale":"Without control plane logs there is no record of API activity to support detection or investigation.","Impact":"Log ingestion and retention costs rise with the categories selected, most of all with full audit logging."},
{"Id":"AKS_0002","Profile":"L1","Assessment":"Automated","Source":"Node","Kind":"NodeFile","Locator":"kubeconfig-mode","Area":"Worker node configuration files","AuditCheck":"Kubelet kubeconfig file permissions are 644 or more restrictive","Expected":"Mode 644 or more restrictive","Steps":"On one node per node pool, as root:\n\nps -efww | grep '[k]ubelet' | grep -- '--kubeconfig'\nstat -c '%a %U:%G %n' /var/lib/kubelet/kubeconfig\n\nUse the path shown by the first command if it differs.","CheckType":"Node command (run by the cluster operator)","Rationale":"The file holds the credentials the kubelet uses to reach the API server, so other local users must not be able to change it.","Impact":"None expected; the kubelet runs as the file owner."},
{"Id":"AKS_0003","Profile":"L1","Assessment":"Automated","Source":"Node","Kind":"NodeFile","Locator":"kubeconfig-owner","Area":"Worker node configuration files","AuditCheck":"Kubelet kubeconfig file is owned by root:root","Expected":"Owner root, group root","Steps":"On one node per node pool, as root:\n\nps -efww | grep '[k]ubelet' | grep -- '--kubeconfig'\nstat -c '%a %U:%G %n' /var/lib/kubelet/kubeconfig\n\nUse the path shown by the first command if it differs.","CheckType":"Node command (run by the cluster operator)","Rationale":"Ownership by root stops unprivileged accounts replacing the kubelet's API credentials.","Impact":"None expected; the kubelet runs as root."},
{"Id":"AKS_0004","Profile":"L1","Assessment":"Automated","Source":"Node","Kind":"NodeFile","Locator":"azurejson-mode","Area":"Worker node configuration files","AuditCheck":"azure.json file permissions are 644 or more restrictive","Expected":"Mode 644 or more restrictive","Steps":"On one node per node pool, as root:\n\nstat -c '%a %U:%G %n' /etc/kubernetes/azure.json","CheckType":"Node command (run by the cluster operator)","Rationale":"The file describes the node's Azure identity and cloud settings; write access for other users would let them redirect it.","Impact":"None expected; node components read the file as root."},
{"Id":"AKS_0005","Profile":"L1","Assessment":"Automated","Source":"Node","Kind":"NodeFile","Locator":"azurejson-owner","Area":"Worker node configuration files","AuditCheck":"azure.json file is owned by root:root","Expected":"Owner root, group root","Steps":"On one node per node pool, as root:\n\nstat -c '%a %U:%G %n' /etc/kubernetes/azure.json","CheckType":"Node command (run by the cluster operator)","Rationale":"Ownership by root stops unprivileged accounts altering the node's cloud provider settings.","Impact":"None expected; node components read the file as root."},
{"Id":"AKS_0006","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"AnonymousAuth","Area":"Kubelet","AuditCheck":"Kubelet anonymous authentication is disabled","Expected":"authentication.anonymous.enabled = false","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.authentication.anonymous.enabled for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"Anonymous requests to the kubelet API can expose pod and node data and, with weak authorisation, allow commands to run in containers.","Impact":"Clients that relied on unauthenticated kubelet access stop working."},
{"Id":"AKS_0007","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"AuthorizationMode","Area":"Kubelet","AuditCheck":"Kubelet authorisation mode is not AlwaysAllow","Expected":"authorization.mode = Webhook (anything except AlwaysAllow)","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.authorization.mode for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"AlwaysAllow lets any authenticated caller use every kubelet API, including exec and log access.","Impact":"Callers need explicit RBAC permission on node subresources."},
{"Id":"AKS_0008","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"ClientCaFile","Area":"Kubelet","AuditCheck":"Kubelet client certificate authority file is configured","Expected":"authentication.x509.clientCAFile is set","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.authentication.x509.clientCAFile for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"A client CA lets the kubelet verify that requests really come from the API server.","Impact":"TLS must be configured consistently on the API server and kubelets."},
{"Id":"AKS_0009","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"Kubelet","Locator":"ReadOnlyPort","Area":"Kubelet","AuditCheck":"Kubelet read-only port is disabled","Expected":"readOnlyPort = 0","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.readOnlyPort for each node. The field is omitted when it is 0.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"The read-only port serves node and workload information with no authentication or authorisation.","Impact":"Monitoring tools that scrape port 10255 must move to the authenticated port."},
{"Id":"AKS_0010","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"IptablesChains","Area":"Kubelet","AuditCheck":"Kubelet manages its iptables utility chains","Expected":"makeIPTablesUtilChains = true","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.makeIPTablesUtilChains for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"Letting the kubelet maintain its chains keeps node firewall rules in step with pod networking.","Impact":"Conflicts are possible where another tool manages the same iptables chains."},
{"Id":"AKS_0011","Profile":"L2","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"EventQps","Area":"Kubelet","AuditCheck":"Kubelet event recording rate captures events appropriately","Expected":"eventRecordQPS = 0, or a value suited to the cluster's event volume","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.eventRecordQPS for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"A rate limit that is too low drops events that may matter for security monitoring.","Impact":"A very high or unlimited rate can add load to the API server."},
{"Id":"AKS_0012","Profile":"L2","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"RotateCertificates","Area":"Kubelet","AuditCheck":"Kubelet client certificate rotation is enabled","Expected":"rotateCertificates = true","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.rotateCertificates for each node. The field is omitted when it is false.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"Automatic rotation avoids outages from expired client certificates and limits how long a stolen certificate is useful.","Impact":"None expected."},
{"Id":"AKS_0013","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"Kubelet","Locator":"RotateServerCertificates","Area":"Kubelet","AuditCheck":"Kubelet serving certificate rotation is enabled","Expected":"serverTLSBootstrap = true, or feature gate RotateKubeletServerCertificate = true","Steps":"kubectl get --raw /api/v1/nodes/<node>/proxy/configz\n\nRead kubeletconfig.serverTLSBootstrap and kubeletconfig.featureGates.RotateKubeletServerCertificate for each node.","CheckType":"Kubernetes API (live kubelet configuration)","Rationale":"Rotating the kubelet's serving certificate avoids expiry outages and limits exposure of a compromised key.","Impact":"Serving certificate requests must be approved by the platform."},
{"Id":"AKS_0014","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"ClusterAdmin","Locator":"","Area":"RBAC and service accounts","AuditCheck":"The cluster-admin role is bound only where required","Expected":"Only approved administrative identities are bound to cluster-admin","Steps":"kubectl get clusterrolebindings,rolebindings --all-namespaces -o json\n\nList every subject of a binding whose roleRef is ClusterRole cluster-admin.","CheckType":"Kubernetes API (RBAC review)","Rationale":"cluster-admin grants unrestricted control of every resource in the cluster.","Impact":"Identities that lose the role need narrower roles for their work."},
{"Id":"AKS_0015","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"Secrets","Area":"RBAC and service accounts","AuditCheck":"Read access to Secrets is limited to identities that need it","Expected":"No unnecessary get, list or watch on secrets","Steps":"kubectl get roles,clusterroles,rolebindings,clusterrolebindings --all-namespaces -o json\n\nFind rules that allow get, list or watch on secrets and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Secrets hold credentials; read access is often enough to escalate privileges.","Impact":"Components that read secrets they do not own need their own scoped roles."},
{"Id":"AKS_0016","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacWildcard","Locator":"","Area":"RBAC and service accounts","AuditCheck":"Wildcards are avoided in Roles and ClusterRoles","Expected":"No custom role uses * for verbs, resources or API groups","Steps":"kubectl get roles,clusterroles --all-namespaces -o json\n\nList custom roles with * in verbs, resources or apiGroups, and the subjects bound to them.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Wildcards grant rights to resource types added later that nobody reviewed.","Impact":"Roles must list the resources and verbs they need."},
{"Id":"AKS_0017","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"CreatePods","Area":"RBAC and service accounts","AuditCheck":"Permission to create pods is limited","Expected":"Only identities that deploy workloads can create pods","Steps":"kubectl get roles,clusterroles,rolebindings,clusterrolebindings --all-namespaces -o json\n\nFind rules that allow create on pods and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Anyone who can create a pod can mount secrets and service accounts available in that namespace.","Impact":"Deployment pipelines need explicit, namespace-scoped rights."},
{"Id":"AKS_0018","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"DefaultServiceAccount","Locator":"","Area":"RBAC and service accounts","AuditCheck":"Default service accounts are not actively used","Expected":"No workload pod runs as the default service account and no role is bound to it","Steps":"kubectl get pods,serviceaccounts,rolebindings,clusterrolebindings --all-namespaces -o json\n\nList workload pods whose service account is default, and bindings whose subject is a default service account.","CheckType":"Kubernetes API (workload review)","Rationale":"Rights given to a shared default account are inherited by every pod that does not name its own.","Impact":"Workloads need a dedicated service account in their manifests."},
{"Id":"AKS_0019","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"TokenMount","Locator":"","Area":"RBAC and service accounts","AuditCheck":"Service account tokens are mounted only where needed","Expected":"automountServiceAccountToken is false unless the workload calls the Kubernetes API or uses workload identity","Steps":"kubectl get pods,serviceaccounts --all-namespaces -o json\n\nFor each workload pod read spec.automountServiceAccountToken, falling back to the service account's setting, then to true.","CheckType":"Kubernetes API (workload review)","Rationale":"A mounted token is an API credential that an attacker inside the container can use.","Impact":"Pods that call the Kubernetes API must opt in to the token."},
{"Id":"AKS_0020","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"BindEscalateImpersonate","Area":"RBAC and service accounts","AuditCheck":"Bind, escalate and impersonate permissions are limited","Expected":"Only approved administrative identities hold bind, escalate or impersonate","Steps":"kubectl get roles,clusterroles,rolebindings,clusterrolebindings --all-namespaces -o json\n\nFind rules that name the bind, escalate or impersonate verbs and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Each of these verbs lets a holder gain rights beyond those granted directly.","Impact":"Operators that manage RBAC on behalf of users may need a redesign."},
{"Id":"AKS_0021","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"CreateStorage","Area":"RBAC and service accounts","AuditCheck":"Permission to create persistent storage is limited","Expected":"Only approved identities can create PersistentVolumes, PersistentVolumeClaims or StorageClasses","Steps":"kubectl get roles,clusterroles,rolebindings,clusterrolebindings --all-namespaces -o json\n\nFind rules that allow create on persistentvolumes, persistentvolumeclaims or storageclasses and trace their bindings.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Volume creation can expose host paths or other tenants' data and can provision cloud storage.","Impact":"Teams need a defined route for requesting storage."},
{"Id":"AKS_0022","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"NodesProxy","Area":"RBAC and service accounts","AuditCheck":"Access to the nodes/proxy subresource is limited","Expected":"Only approved platform identities can use nodes/proxy","Steps":"kubectl get clusterroles,clusterrolebindings -o json\n\nFind rules that cover nodes/proxy (directly, through nodes/* or through *) and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"nodes/proxy reaches the kubelet API directly, bypassing admission control and audit logging.","Impact":"Monitoring agents that scrape kubelets this way need an alternative."},
{"Id":"AKS_0023","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"CsrApproval","Area":"RBAC and service accounts","AuditCheck":"Permission to approve certificate signing requests is limited","Expected":"Only tightly controlled administrative identities can update certificatesigningrequests/approval","Steps":"kubectl get clusterroles,clusterrolebindings -o json\n\nFind rules that allow update or patch on certificatesigningrequests/approval and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Approving a request can mint a client certificate for any identity, including node and admin identities.","Impact":"Certificate automation needs a dedicated, narrowly scoped approver."},
{"Id":"AKS_0024","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"Webhooks","Area":"RBAC and service accounts","AuditCheck":"Permission to change admission webhook configurations is limited","Expected":"Only approved platform identities can create, change or delete webhook configurations","Steps":"kubectl get clusterroles,clusterrolebindings -o json\nkubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o json\n\nFind rules that allow writes to webhook configurations, trace their bindings, and list the configurations present.","CheckType":"Kubernetes API (RBAC review)","Rationale":"A webhook sees, and can rewrite, every object it is registered for, so control of webhooks is control of the cluster.","Impact":"Tools that install their own webhooks need an approved installation route."},
{"Id":"AKS_0025","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"RbacGrant","Locator":"TokenCreate","Area":"RBAC and service accounts","AuditCheck":"Permission to create service account tokens is limited","Expected":"Only identities with a documented need can create serviceaccounts/token","Steps":"kubectl get roles,clusterroles,rolebindings,clusterrolebindings --all-namespaces -o json\n\nFind rules that allow create on serviceaccounts/token and trace their bindings to subjects.","CheckType":"Kubernetes API (RBAC review)","Rationale":"Creating a token for another service account lets the caller act as that account.","Impact":"Pipelines that mint tokens for other accounts need a scoped alternative."},
{"Id":"AKS_0026","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"PodFlag","Locator":"Privileged","Area":"Pod security","AuditCheck":"Privileged containers are not admitted to workload namespaces","Expected":"No workload pod sets privileged: true, and admission control blocks it","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nList workload pods with securityContext.privileged true, and read each namespace's pod-security.kubernetes.io/enforce label.","CheckType":"Kubernetes API (workload review)","Rationale":"A privileged container has almost the same access to the node as a root process on the host.","Impact":"Workloads that need host access require a documented exception."},
{"Id":"AKS_0027","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"PodFlag","Locator":"HostPID","Area":"Pod security","AuditCheck":"Pods sharing the host process ID namespace are not admitted","Expected":"No workload pod sets hostPID: true, and admission control blocks it","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nList workload pods with spec.hostPID true, and read each namespace's pod-security.kubernetes.io/enforce label.","CheckType":"Kubernetes API (workload review)","Rationale":"A pod in the host PID namespace can see, and with enough privilege signal or inspect, every process on the node.","Impact":"Node-level debugging and monitoring agents need an exception."},
{"Id":"AKS_0028","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"PodFlag","Locator":"HostIPC","Area":"Pod security","AuditCheck":"Pods sharing the host IPC namespace are not admitted","Expected":"No workload pod sets hostIPC: true, and admission control blocks it","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nList workload pods with spec.hostIPC true, and read each namespace's pod-security.kubernetes.io/enforce label.","CheckType":"Kubernetes API (workload review)","Rationale":"Host IPC access lets a pod read shared memory used by other processes on the node.","Impact":"Rarely needed; affected workloads require an exception."},
{"Id":"AKS_0029","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"PodFlag","Locator":"HostNetwork","Area":"Pod security","AuditCheck":"Pods sharing the host network namespace are not admitted","Expected":"No workload pod sets hostNetwork: true, and admission control blocks it","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nList workload pods with spec.hostNetwork true, and read each namespace's pod-security.kubernetes.io/enforce label.","CheckType":"Kubernetes API (workload review)","Rationale":"A host-network pod bypasses network policy and can reach node-local services.","Impact":"Ingress or CNI components that need host networking require an exception."},
{"Id":"AKS_0030","Profile":"L1","Assessment":"Automated","Source":"Kubernetes","Kind":"PodFlag","Locator":"PrivilegeEscalation","Area":"Pod security","AuditCheck":"Containers that allow privilege escalation are not admitted","Expected":"No workload container sets allowPrivilegeEscalation: true, and admission control blocks it","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nList workload containers with securityContext.allowPrivilegeEscalation true, and read each namespace's pod-security.kubernetes.io/enforce label.","CheckType":"Kubernetes API (workload review)","Rationale":"Privilege escalation lets a process gain more rights than its parent, for example through setuid binaries.","Impact":"Images that rely on setuid helpers need rebuilding."},
{"Id":"AKS_0031","Profile":"L1","Assessment":"Manual","Source":"AzureCluster","Kind":"CniOverlay","Locator":"","Area":"Network policy and CNI","AuditCheck":"Azure CNI Overlay is the cluster network model","Expected":"networkPlugin = azure and networkPluginMode = overlay","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead networkProfile.networkPlugin, networkPluginMode, networkPolicy and networkDataplane.","CheckType":"Azure CLI (read)","Rationale":"Overlay networking is the platform's current recommended model and supports the current policy engines.","Impact":"Changing the network model of an existing cluster is a planned migration."},
{"Id":"AKS_0032","Profile":"L2","Assessment":"Automated","Source":"Kubernetes","Kind":"NetworkPolicyNamespaces","Locator":"","Area":"Network policy and CNI","AuditCheck":"Every workload namespace has NetworkPolicy objects","Expected":"Each namespace that runs workload pods has at least one NetworkPolicy, and a policy engine is enabled","Steps":"kubectl get networkpolicies,pods --all-namespaces -o json\n\nList namespaces that run workload pods and have no NetworkPolicy.","CheckType":"Kubernetes API (workload review)","Rationale":"Without a policy every pod can reach every other pod in the cluster.","Impact":"Policies must be designed per application or legitimate traffic is blocked."},
{"Id":"AKS_0033","Profile":"L2","Assessment":"Automated","Source":"Kubernetes","Kind":"SecretEnv","Locator":"","Area":"Secrets management","AuditCheck":"Secrets are mounted as files, not exposed as environment variables","Expected":"No workload uses secretKeyRef or envFrom.secretRef without a documented exception","Steps":"kubectl get deployments,statefulsets,daemonsets,jobs,cronjobs,pods --all-namespaces -o json\n\nList workload containers that reference a secret through env.valueFrom.secretKeyRef or envFrom.secretRef. Variable values are not recorded.","CheckType":"Kubernetes API (workload review)","Rationale":"Environment variables leak into logs, crash dumps and child processes, and do not pick up rotated values.","Impact":"Applications must read secrets from files."},
{"Id":"AKS_0034","Profile":"L2","Assessment":"Manual","Source":"Kubernetes","Kind":"ExternalSecrets","Locator":"","Area":"Secrets management","AuditCheck":"Secrets are held in an external secret store","Expected":"Sensitive values are stored in Azure Key Vault (or equivalent) and delivered through the Secrets Store CSI driver","Steps":"kubectl get secretproviderclasses --all-namespaces -o json\nkubectl get secrets --all-namespaces --no-headers (table output: namespace, name and type only)\naz aks show -g {RG} -n {CLUSTER} (addonProfiles.azureKeyvaultSecretsProvider)","CheckType":"Kubernetes API and Azure CLI (read)","Rationale":"An external store adds access control, audit and rotation that native Secrets do not provide.","Impact":"Workloads need identity-based access to the store and must reload rotated values."},
{"Id":"AKS_0035","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"NamespaceInventory","Locator":"","Area":"General policies","AuditCheck":"Namespaces are used as administrative boundaries","Expected":"Workloads are separated into purpose-specific namespaces with scoped access, quotas and network policies","Steps":"kubectl get namespaces,rolebindings,resourcequotas,networkpolicies,pods --all-namespaces -o json\n\nCount role bindings, quotas, network policies and pods per namespace.","CheckType":"Kubernetes API (inventory)","Rationale":"Namespaces are the unit that RBAC, quotas and network policies attach to.","Impact":"Restructuring namespaces means redeploying workloads."},
{"Id":"AKS_0036","Profile":"L2","Assessment":"Manual","Source":"Kubernetes","Kind":"SecurityContext","Locator":"","Area":"General policies","AuditCheck":"Pods and containers define a restrictive security context","Expected":"Workload containers run as non-root, block privilege escalation, drop capabilities and use a seccomp profile","Steps":"kubectl get pods,namespaces --all-namespaces -o json\n\nCount workload containers missing runAsNonRoot, allowPrivilegeEscalation: false, a seccomp profile or capabilities drop ALL.","CheckType":"Kubernetes API (workload review)","Rationale":"An explicit security context limits what a compromised container can do.","Impact":"Images that assume root or extra capabilities need changes."},
{"Id":"AKS_0037","Profile":"L2","Assessment":"Automated","Source":"Kubernetes","Kind":"DefaultNamespace","Locator":"","Area":"General policies","AuditCheck":"The default namespace is not used for workloads","Expected":"No application resources in the default namespace","Steps":"kubectl get pods,services,deployments,statefulsets,daemonsets,jobs,cronjobs,ingresses,serviceaccounts -n default -o json\nkubectl get configmaps -n default --no-headers\nkubectl get secrets -n default --no-headers (table output: names only)","CheckType":"Kubernetes API (inventory)","Rationale":"Resources in default escape namespace-scoped access control, quotas and policies.","Impact":"Workloads must be moved to dedicated namespaces."},
{"Id":"AKS_0038","Profile":"L1","Assessment":"Manual","Source":"AzureApi","Kind":"ImageScanning","Locator":"","Area":"Image registry and scanning","AuditCheck":"Container images are scanned for vulnerabilities","Expected":"Defender for Containers on the Standard tier with registry vulnerability assessment, or an equivalent third-party scanner","Steps":"az security pricing show --name Containers\naz aks show -g {RG} -n {CLUSTER}\n\nRead pricingTier, the ContainerRegistriesVulnerabilityAssessments extension and securityProfile.defender.","CheckType":"Azure CLI (read)","Rationale":"Scanning finds known vulnerabilities in images before and after they are deployed.","Impact":"Defender for Containers is charged per vCore."},
{"Id":"AKS_0039","Profile":"L1","Assessment":"Manual","Source":"AzureApi","Kind":"AcrAccess","Locator":"","Area":"Image registry and scanning","AuditCheck":"Access to Azure Container Registry is minimised and scoped","Expected":"Registry admin account disabled; push, delete and administration rights limited to approved identities","Steps":"az acr list\naz role assignment list --scope <registry id>\n\nRead adminUserEnabled and roleAssignmentMode, and list the role assignments on each registry the cluster uses.","CheckType":"Azure CLI (read)","Rationale":"Anyone who can push to a registry the cluster trusts can run code in the cluster.","Impact":"Pipelines using the admin account must move to identity-based access."},
{"Id":"AKS_0040","Profile":"L1","Assessment":"Manual","Source":"AzureApi","Kind":"AcrPull","Locator":"","Area":"Image registry and scanning","AuditCheck":"The cluster has pull-only access to Azure Container Registry","Expected":"The kubelet identity holds only AcrPull (or Container Registry Repository Reader) on registries","Steps":"az aks show -g {RG} -n {CLUSTER} (identityProfile.kubeletidentity)\naz role assignment list --assignee <kubelet object id> --all","CheckType":"Azure CLI (read)","Rationale":"A node identity with push or management rights lets a node compromise poison the registry.","Impact":"None expected; nodes only need to pull."},
{"Id":"AKS_0041","Profile":"L2","Assessment":"Manual","Source":"Kubernetes","Kind":"ApprovedRegistries","Locator":"","Area":"Image registry and scanning","AuditCheck":"Workloads are restricted to approved container registries","Expected":"An admission policy allows images only from approved registries, and running images comply","Steps":"kubectl get pods --all-namespaces -o json\nkubectl get constraint -o json\naz aks show -g {RG} -n {CLUSTER} (addonProfiles.azurepolicy)\n\nList the registries of running images and any allowed-image constraints.","CheckType":"Kubernetes API and Azure CLI (read)","Rationale":"Restricting image sources stops untrusted or unscanned images being deployed.","Impact":"Public images must be mirrored into an approved registry."},
{"Id":"AKS_0042","Profile":"L1","Assessment":"Manual","Source":"Kubernetes","Kind":"DedicatedServiceAccounts","Locator":"","Area":"Workload identity","AuditCheck":"Workloads use dedicated service accounts","Expected":"Each workload has its own service account with least-privilege bindings; workloads reaching Azure use workload identity","Steps":"kubectl get pods,serviceaccounts --all-namespaces -o json\naz aks show -g {RG} -n {CLUSTER} (oidcIssuerProfile, securityProfile.workloadIdentity)","CheckType":"Kubernetes API and Azure CLI (read)","Rationale":"A dedicated account lets rights and audit trails be tied to a single workload.","Impact":"Manifests need a service account per workload."},
{"Id":"AKS_0043","Profile":"L1","Assessment":"Manual","Source":"AzureCluster","Kind":"Kms","Locator":"","Area":"Secrets encryption (KMS)","AuditCheck":"Kubernetes Secrets are encrypted at rest with KMS","Expected":"KMS data encryption is enabled for the cluster","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead securityProfile.kubernetesResourceObjectEncryptionProfile.infrastructureEncryption and securityProfile.azureKeyVaultKms.","CheckType":"Azure CLI (read)","Rationale":"KMS adds an encryption layer for secret data in etcd beyond platform disk encryption.","Impact":"With customer-managed keys, loss of access to the key makes secrets unreadable."},
{"Id":"AKS_0044","Profile":"L1","Assessment":"Automated","Source":"AzureCluster","Kind":"ApiEndpoint","Locator":"","Area":"Cluster networking","AuditCheck":"Access to the control plane endpoint is restricted","Expected":"Private cluster, or authorised IP ranges limited to approved addresses","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead apiServerAccessProfile.enablePrivateCluster and authorizedIpRanges.","CheckType":"Azure CLI (read)","Rationale":"An API server reachable from any address is exposed to credential attacks and to vulnerabilities in the API server.","Impact":"Administrators and pipelines must connect from approved networks."},
{"Id":"AKS_0045","Profile":"L2","Assessment":"Automated","Source":"AzureCluster","Kind":"PrivateCluster","Locator":"","Area":"Cluster networking","AuditCheck":"The cluster is private and its public API server name is disabled","Expected":"enablePrivateCluster = true and the public FQDN is disabled","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead apiServerAccessProfile.enablePrivateCluster and enablePrivateClusterPublicFqdn.","CheckType":"Azure CLI (read)","Rationale":"A private cluster keeps the API server off the internet; removing the public name also stops it being discoverable.","Impact":"Clients need private connectivity and private DNS resolution."},
{"Id":"AKS_0046","Profile":"L1","Assessment":"Automated","Source":"AzureCluster","Kind":"PrivateNodes","Locator":"","Area":"Cluster networking","AuditCheck":"Node pools do not assign public IP addresses to nodes","Expected":"enableNodePublicIp = false on every node pool","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead agentPoolProfiles[].enableNodePublicIp.","CheckType":"Azure CLI (read)","Rationale":"Nodes with public addresses are directly reachable from the internet.","Impact":"Outbound access must go through a load balancer, NAT gateway or firewall."},
{"Id":"AKS_0047","Profile":"L1","Assessment":"Automated","Source":"AzureCluster","Kind":"NetworkPolicyEngine","Locator":"","Area":"Cluster networking","AuditCheck":"A network policy engine is enabled","Expected":"networkProfile.networkPolicy is azure, calico or cilium (not none)","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead networkProfile.networkPolicy and networkDataplane.","CheckType":"Azure CLI (read)","Rationale":"NetworkPolicy objects have no effect unless an engine enforces them.","Impact":"Enabling or changing the engine on an existing cluster needs planning."},
{"Id":"AKS_0048","Profile":"L2","Assessment":"Manual","Source":"Kubernetes","Kind":"ExternalTls","Locator":"","Area":"Cluster networking","AuditCheck":"Externally exposed workloads use HTTPS with valid certificates","Expected":"Every external hostname is served over TLS with a valid certificate; plain HTTP is disabled or redirected","Steps":"kubectl get ingresses,services --all-namespaces -o json\nkubectl get gateways.gateway.networking.k8s.io --all-namespaces -o json\n\nList Ingresses without a TLS section, Gateway listener protocols and LoadBalancer Services.","CheckType":"Kubernetes API (workload review)","Rationale":"Unencrypted entry points expose credentials and data in transit.","Impact":"Certificates must be issued, bound and renewed for each hostname."},
{"Id":"AKS_0049","Profile":"L2","Assessment":"Manual","Source":"AzureCluster","Kind":"EntraRbac","Locator":"","Area":"Authentication and authorisation","AuditCheck":"Microsoft Entra ID identities are used with Kubernetes RBAC","Expected":"Managed Entra integration and Kubernetes RBAC enabled, with approved admin groups and local accounts disabled","Steps":"az aks show -g {RG} -n {CLUSTER}\n\nRead aadProfile.managed, enableRbac, aadProfile.enableAzureRbac, aadProfile.adminGroupObjectIds and disableLocalAccounts.","CheckType":"Azure CLI (read)","Rationale":"Entra sign-in gives individual accountability, conditional access and central revocation; local accounts bypass all three.","Impact":"Users and pipelines need Entra identities and group membership."},
{"Id":"AKS_0050","Profile":"L2","Assessment":"Manual","Source":"AzureCluster","Kind":"EntraAuthz","Locator":"","Area":"Authentication and authorisation","AuditCheck":"Microsoft Entra ID authorisation is used for the Kubernetes API","Expected":"Managed Entra integration and Azure RBAC for Kubernetes enabled, with least-privilege role assignments","Steps":"az aks show -g {RG} -n {CLUSTER}\naz role assignment list --scope {CLUSTER_ID} --include-inherited\n\nRead aadProfile.managed, aadProfile.enableAzureRbac, aadProfile.tenantId and disableLocalAccounts, and list the Kubernetes role assignments.","CheckType":"Azure CLI (read)","Rationale":"Azure role assignments put Kubernetes access under the same governance, review and audit as other Azure access.","Impact":"Access granted through Kubernetes bindings for Entra identities must be migrated."}
]
'@ | ConvertFrom-Json
$allowedProfiles = if ($Profile -eq 'Level1') { @('L1') } else { @('L1','L2') }
$catalog = @($catalog | Where-Object { $allowedProfiles -contains $_.Profile })
$catalog = @($catalog | Where-Object {
    switch ($_.Source) {
        'Kubernetes'   { $useKube }
        'Node'         { $useKube }
        'AzureCluster' { $null -ne $aks }
        'AzureApi'     { $useAzure -and [bool]$azPath }
        default        { $false }
    }
})
if ($catalog.Count -eq 0) { throw 'No checks match the selected -Scope and -Profile.' }
$catalogById = @{}
foreach ($entry in $catalog) { $catalogById[$entry.Id] = $entry }

# Permission targets for the RBAC grant checks. ApiGroup '' is the core group.
$rbacTargets = @{
    'Secrets'                 = @{ ApiGroup=''; Resources=@('secrets'); Verbs=@('get','list','watch'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'CreatePods'              = @{ ApiGroup=''; Resources=@('pods'); Verbs=@('create'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'BindEscalateImpersonate' = @{ ApiGroup='*'; Resources=@(); Verbs=@('bind','escalate','impersonate'); AnyResource=$true; ExplicitVerbsOnly=$true }
    'CreateStorage'           = @{ ApiGroup='*'; Resources=@('persistentvolumes','persistentvolumeclaims','storageclasses'); Verbs=@('create'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'NodesProxy'              = @{ ApiGroup=''; Resources=@('nodes/proxy'); Verbs=@('get','create','update','patch','delete'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'CsrApproval'             = @{ ApiGroup='certificates.k8s.io'; Resources=@('certificatesigningrequests/approval'); Verbs=@('update','patch'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'Webhooks'                = @{ ApiGroup='admissionregistration.k8s.io'; Resources=@('validatingwebhookconfigurations','mutatingwebhookconfigurations'); Verbs=@('create','update','patch','delete','deletecollection'); AnyResource=$false; ExplicitVerbsOnly=$false }
    'TokenCreate'             = @{ ApiGroup=''; Resources=@('serviceaccounts/token'); Verbs=@('create'); AnyResource=$false; ExplicitVerbsOnly=$false }
}

# ---------------------------------------------------------------------------------------------------------------------
# Result recording and report shaping
# ---------------------------------------------------------------------------------------------------------------------
$rows = New-Object 'System.Collections.Generic.List[object]'
function Add-Result {
    param($Control, [string]$Status, [string]$Actual = '', [string]$Evidence = '', [string]$Notes = '')
    $rows.Add([pscustomobject][ordered]@{
        Cluster=$ClusterName; ResourceGroup=$ResourceGroup; Subscription=$subscriptionDisplay; TimestampUTC=$runUtc
        KubernetesVersion=$kubeVersion; KubeContext=$kubeContextName; ScriptRevision=$scriptRevision
        ControlId=$Control.Id; Status=$Status; Actual=$Actual; Evidence=$Evidence; Notes=$Notes
    }) | Out-Null
}
function ConvertTo-SpreadsheetRow {
    param($Row)
    $item = $catalogById[$Row.ControlId]
    if ($null -eq $item) { throw 'No reporting metadata was found for an audit check.' }
    $steps = ([string]$item.Steps).Replace('{CLUSTER_ID}', $(if ($clusterId) { $clusterId } else { '<cluster resource id>' }))
    $steps = $steps.Replace('{CLUSTER}', $(if ($Row.Cluster) { [string]$Row.Cluster } else { '<cluster>' }))
    $steps = $steps.Replace('{RG}', $(if ($Row.ResourceGroup) { [string]$Row.ResourceGroup } else { '<resource group>' }))
    $interpretation = switch ($Row.Status) {
        'Pass' { 'Pass: observed configuration met the tested requirement.' }
        'Fail' { 'Fail: observed configuration did not meet the tested requirement.' }
        'Unknown' { 'Unknown: configuration could not be established; this result is unresolved.' }
        'Error' { 'Error: the query failed; this result is unresolved. See Review Notes.' }
        'ManualReview' { 'ManualReview: confirmation against approved policy is required; this result is unresolved.' }
        'NotApplicable' { 'NotApplicable: this check does not apply to this cluster.' }
        default { throw ('Unexpected audit status: ' + $Row.Status) }
    }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    if ($Row.Notes) { $notes.Add([string]$Row.Notes) }
    if ($contextWarning -and $item.Source -in 'Kubernetes','Node') { $notes.Add($contextWarning) }
    $notes.Add(('Collected (UTC): {0}.' -f $Row.TimestampUTC))
    $profileName = if ($item.Profile -eq 'L1') { 'Level 1' } else { 'Level 2' }
    return [pscustomobject][ordered]@{
        'Cluster'=$Row.Cluster
        'Resource Group'=$Row.ResourceGroup
        'Subscription'=$Row.Subscription
        'Check Id'=$Row.ControlId
        'Area'=$item.Area
        'Audit Check'=$item.AuditCheck
        'Profile'=$profileName
        'Assessment'=$item.Assessment
        'Recommended Value / Threshold'=$item.Expected
        'Audit Command/Steps'=$steps
        'Result During Audit'=$Row.Actual
        'Evidence'=$Row.Evidence
        'Result Interpretation'=$interpretation
        'Check Type'=$item.CheckType
        'Review Notes'=($notes -join ' ')
        'Rationale'=$item.Rationale
        'Potential impact if actioned'=$item.Impact
        'Kubernetes Version'=$Row.KubernetesVersion
        'Kube Context'=$Row.KubeContext
        'Script Revision'=$Row.ScriptRevision
    }
}
function Get-AreaSummary {
    param([object[]]$Rows)
    $controls = foreach ($group in ($Rows | Group-Object ControlId)) {
        $statuses = @($group.Group | ForEach-Object { $_.Status })
        $status = if ($statuses -contains 'Fail') { 'Fail' }
                  elseif (@($statuses | Where-Object { $_ -in 'Unknown','Error','ManualReview' }).Count -gt 0) { 'Unresolved' }
                  elseif ($statuses -contains 'Pass') { 'Pass' }
                  else { 'NotApplicable' }
        [pscustomobject]@{Area=$catalogById[$group.Name].Area; Status=$status}
    }
    foreach ($group in ($controls | Group-Object Area | Sort-Object Name)) {
        $pass = @($group.Group | Where-Object { $_.Status -eq 'Pass' }).Count
        $fail = @($group.Group | Where-Object { $_.Status -eq 'Fail' }).Count
        $unresolved = @($group.Group | Where-Object { $_.Status -eq 'Unresolved' }).Count
        $na = @($group.Group | Where-Object { $_.Status -eq 'NotApplicable' }).Count
        $percent = if ($pass + $fail -gt 0) { 100.0 * $pass / ($pass + $fail) } else { $null }
        [pscustomobject]@{Area=$group.Name; Pass=$pass; Fail=$fail; Unresolved=$unresolved; NotApplicable=$na; AssessedPassPercent=$percent}
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Cluster property helpers (az aks show)
# ---------------------------------------------------------------------------------------------------------------------
function Get-Aks {
    if ($null -eq $aks) { Stop-Unresolved 'Cluster properties (az aks show) are not available in this run.' }
    return $aks
}
function Get-AzureRbacState {
    # $true or $false when known from the cluster properties, otherwise $null.
    if ($null -eq $aks) { return $null }
    return ([bool](Get-Value $aks 'aadProfile','enableAzureRbac'))
}
function Get-AzureRbacNote {
    $state = Get-AzureRbacState
    if ($null -eq $state) { return 'Whether Azure role assignments also grant Kubernetes access on this cluster is not known in this run; review them if Microsoft Entra ID authorisation is enabled.' }
    if ($state) { return 'Microsoft Entra ID authorisation is enabled, so Azure role assignments (for example the Azure Kubernetes Service RBAC roles) also grant Kubernetes access and must be reviewed alongside this result.' }
    return 'Microsoft Entra ID authorisation for the Kubernetes API is not enabled, so Kubernetes RBAC is the only authorisation source.'
}
function Get-NetworkSummary {
    $cluster = Get-Aks
    return ('networkPlugin={0}; networkPluginMode={1}; networkPolicy={2}; networkDataplane={3}' -f
        (Format-Evidence (Get-Value $cluster 'networkProfile','networkPlugin')),
        (Format-Evidence (Get-Value $cluster 'networkProfile','networkPluginMode')),
        (Format-Evidence (Get-Value $cluster 'networkProfile','networkPolicy')),
        (Format-Evidence (Get-Value $cluster 'networkProfile','networkDataplane')))
}

# ---------------------------------------------------------------------------------------------------------------------
# Kubernetes workload helpers
# ---------------------------------------------------------------------------------------------------------------------
function Test-SystemNamespace { param([string]$Name) return ($SystemNamespace -contains $Name) }
function Get-ObjectNamespace { param($Object) return [string](Get-Value $Object 'metadata','namespace') }
function Get-ObjectName { param($Object) return [string](Get-Value $Object 'metadata','name') }
function Get-AllContainers {
    param($PodSpec)
    foreach ($field in 'containers','initContainers','ephemeralContainers') { Get-List $PodSpec $field }
}
function Get-WorkloadPods {
    Get-KubeItems 'pods' | Where-Object { -not (Test-SystemNamespace (Get-ObjectNamespace $_)) }
}
function Get-WorkloadNamespaces {
    Get-KubeItems 'namespaces' | ForEach-Object { Get-ObjectName $_ } | Where-Object { -not (Test-SystemNamespace $_) }
}
function Get-PodServiceAccount {
    param($Pod)
    $name = [string](Get-Value $Pod 'spec','serviceAccountName')
    if (-not $name) { $name = 'default' }
    return $name
}
function Get-PsaSummary {
    # Pod Security Admission enforce label for each workload namespace.
    $map = [ordered]@{}
    foreach ($namespace in (Get-KubeItems 'namespaces')) {
        $name = Get-ObjectName $namespace
        if (Test-SystemNamespace $name) { continue }
        $level = [string](Get-Value $namespace 'metadata','labels','pod-security.kubernetes.io/enforce')
        $map[$name] = if ($level) { $level } else { '<none>' }
    }
    return $map
}
function Get-ConstraintSummary {
    # Gatekeeper / Azure Policy constraints whose kind matches the pattern. Absent CRDs are reported as none.
    param([string]$Pattern)
    $record = Get-KubeList 'constraint'
    if (-not $record.Ok) { return ('constraints not readable: ' + $record.Error) }
    if ($record.Missing) { return 'none found (no Gatekeeper constraint types are installed)' }
    $found = @($record.Items | Where-Object { [string](Get-Value $_ 'kind') -match $Pattern } | ForEach-Object {
        '{0}/{1} ({2})' -f (Get-Value $_ 'kind'), (Get-ObjectName $_), $(if (Get-Value $_ 'spec','enforcementAction') { Get-Value $_ 'spec','enforcementAction' } else { 'deny' })
    })
    if ($found.Count -eq 0) { return 'none found (kubectl get constraint)' }
    return (Format-Items $found 10)
}
function Get-ImageRegistry {
    param([string]$Image)
    $first = ($Image -split '/')[0]
    if (($Image -split '/').Count -gt 1 -and ($first -match '[.:]' -or $first -eq 'localhost')) { return $first.ToLowerInvariant() }
    return 'docker.io'
}

# ---------------------------------------------------------------------------------------------------------------------
# RBAC helpers
# ---------------------------------------------------------------------------------------------------------------------
function Test-ResourceMatch {
    param([string[]]$RuleResources, [string]$Target)
    if ($RuleResources -contains '*' -or $RuleResources -contains $Target) { return $true }
    $parts = $Target -split '/', 2
    if ($parts.Count -eq 2) {
        if ($RuleResources -contains ($parts[0] + '/*') -or $RuleResources -contains ('*/' + $parts[1])) { return $true }
    }
    return $false
}
function Get-RuleMatch {
    # Emits the matching verbs of an RBAC rule for a permission target, or nothing.
    param($Rule, $Target)
    $resources = @(Get-List $Rule 'resources' | ForEach-Object { [string]$_ })
    if ($resources.Count -eq 0) { return }
    $verbs = @(Get-List $Rule 'verbs' | ForEach-Object { [string]$_ })
    $groups = @(Get-List $Rule 'apiGroups' | ForEach-Object { [string]$_ })
    if ($Target.ApiGroup -ne '*' -and ($groups -notcontains '*') -and ($groups -notcontains $Target.ApiGroup)) { return }
    if (-not $Target.AnyResource) {
        $resourceHit = $false
        foreach ($resource in $Target.Resources) { if (Test-ResourceMatch $resources $resource) { $resourceHit = $true; break } }
        if (-not $resourceHit) { return }
    }
    $matched = @($verbs | Where-Object { $Target.Verbs -contains $_ })
    if ($matched.Count -eq 0 -and -not $Target.ExplicitVerbsOnly -and $verbs -contains '*') { $matched = @('*') }
    foreach ($verb in $matched) { $verb }
}
function Test-SystemSubject {
    param($Subject)
    $kind = [string](Get-Value $Subject 'kind'); $name = [string](Get-Value $Subject 'name')
    if ($kind -eq 'ServiceAccount') { return (Test-SystemNamespace ([string](Get-Value $Subject 'namespace'))) }
    if ($name -match '^system:(authenticated|unauthenticated|anonymous|serviceaccounts)(:|$)') { return $false }
    return ($name -match '^system:')
}
function Format-Subject {
    param($Subject)
    $kind = [string](Get-Value $Subject 'kind'); $name = [string](Get-Value $Subject 'name'); $namespace = [string](Get-Value $Subject 'namespace')
    if ($kind -eq 'ServiceAccount' -and $namespace) { return ('{0}:{1}/{2}' -f $kind, $namespace, $name) }
    return ('{0}:{1}' -f $kind, $name)
}
function Get-RoleKey { param([string]$Kind, [string]$Namespace, [string]$Name) return ('{0}|{1}|{2}' -f $Kind, $Namespace, $Name) }
function Get-RbacGrants {
    # Traces every role that satisfies -RoleTest through its bindings. One record per subject and binding.
    param([scriptblock]$RoleTest)
    $matchedRoles = @{}
    foreach ($role in (Get-KubeItems 'clusterroles')) {
        $detail = & $RoleTest $role
        if ($detail) { $matchedRoles[(Get-RoleKey 'ClusterRole' '' (Get-ObjectName $role))] = [string]$detail }
    }
    foreach ($role in (Get-KubeItems 'roles')) {
        $detail = & $RoleTest $role
        if ($detail) { $matchedRoles[(Get-RoleKey 'Role' (Get-ObjectNamespace $role) (Get-ObjectName $role))] = [string]$detail }
    }
    $grants = New-Object 'System.Collections.Generic.List[object]'
    $bindingSets = @(
        [pscustomobject]@{Kind='ClusterRoleBinding'; Items=@(Get-KubeItems 'clusterrolebindings')},
        [pscustomobject]@{Kind='RoleBinding'; Items=@(Get-KubeItems 'rolebindings')}
    )
    foreach ($set in $bindingSets) {
        foreach ($binding in $set.Items) {
            $refKind = [string](Get-Value $binding 'roleRef','kind'); $refName = [string](Get-Value $binding 'roleRef','name')
            $bindingNamespace = if ($set.Kind -eq 'RoleBinding') { Get-ObjectNamespace $binding } else { '' }
            $key = if ($refKind -eq 'Role') { Get-RoleKey 'Role' $bindingNamespace $refName } else { Get-RoleKey 'ClusterRole' '' $refName }
            if (-not $matchedRoles.ContainsKey($key)) { continue }
            $bindingName = Get-ObjectName $binding
            $managed = ([string](Get-Value $binding 'metadata','labels','kubernetes.io/bootstrapping') -eq 'rbac-defaults') -or
                       ($bindingName -match '^system:') -or
                       ([string](Get-Value $binding 'metadata','labels','kubernetes.azure.com/managedby') -eq 'aks') -or
                       ($null -ne (Get-Value $binding 'metadata','labels','addonmanager.kubernetes.io/mode'))
            $reach = if ($bindingNamespace) { 'namespace ' + $bindingNamespace } else { 'cluster-wide' }
            foreach ($subject in (Get-List $binding 'subjects')) {
                $grants.Add([pscustomobject]@{
                    System  = ($managed -or (Test-SystemSubject $subject))
                    Subject = Format-Subject $subject
                    Text    = ('{0} via {1}/{2} -> {3}/{4} [{5}] ({6})' -f (Format-Subject $subject), $set.Kind, $bindingName, $refKind, $refName, $matchedRoles[$key], $reach)
                }) | Out-Null
            }
        }
    }
    return [pscustomobject]@{RoleCount=$matchedRoles.Count; Grants=@($grants.ToArray())}
}
function Add-GrantResult {
    # Shared outcome for the RBAC grant checks: nothing outside platform identities passes only when Kubernetes RBAC is the sole source.
    param($Control, $Result, [string]$Subject, [string]$ExtraEvidence = '')
    $custom = @($Result.Grants | Where-Object { -not $_.System })
    $system = @($Result.Grants | Where-Object { $_.System })
    $actual = '{0} grant(s) to non-platform subjects; {1} grant(s) to platform-managed subjects (not listed); {2} matching role(s).' -f $custom.Count, $system.Count, $Result.RoleCount
    $evidence = Format-Items @($custom | ForEach-Object { $_.Text })
    if ($ExtraEvidence) { $evidence = $evidence + ' || ' + $ExtraEvidence }
    $rbacNote = Get-AzureRbacNote
    if ($custom.Count -eq 0 -and (Get-AzureRbacState) -eq $false) {
        Add-Result $Control 'Pass' $actual $evidence ('No Kubernetes RBAC binding gives {0} to a subject outside the platform-managed set. {1}' -f $Subject, $rbacNote)
    } elseif ($custom.Count -eq 0) {
        Add-Result $Control 'ManualReview' $actual $evidence ('No Kubernetes RBAC binding gives {0} to a subject outside the platform-managed set. {1}' -f $Subject, $rbacNote)
    } else {
        Add-Result $Control 'ManualReview' $actual $evidence ('Confirm that each listed subject needs {0}. {1}' -f $Subject, $rbacNote)
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Kubelet helpers
# ---------------------------------------------------------------------------------------------------------------------
$script:kubeletState = $null
function Get-KubeletState {
    if ($null -ne $script:kubeletState) { return $script:kubeletState }
    $nodes = @(Get-KubeItems 'nodes')
    $selected = New-Object 'System.Collections.Generic.List[object]'
    $seenPools = @{}
    foreach ($node in $nodes) {
        $pool = [string](Get-Value $node 'metadata','labels','kubernetes.azure.com/agentpool')
        if (-not $pool) { $pool = [string](Get-Value $node 'metadata','labels','agentpool') }
        if (-not $pool) { $pool = '<unlabelled>' }
        if ($NodeScope -eq 'OnePerPool') {
            if ($seenPools.ContainsKey($pool)) { continue }
            $seenPools[$pool] = $true
        }
        $selected.Add([pscustomobject]@{Name=(Get-ObjectName $node); Pool=$pool}) | Out-Null
    }
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $denied = ''
    foreach ($node in $selected) {
        if ($denied) { $entries.Add([pscustomobject]@{Node=$node.Name; Pool=$node.Pool; Config=$null; Error=$denied}) | Out-Null; continue }
        $result = Invoke-Kube @('get', '--raw', ('/api/v1/nodes/{0}/proxy/configz' -f $node.Name), '--request-timeout=60s') 120
        if ($result.ExitCode -ne 0) {
            $message = Get-FirstLine $result.StdErr
            if ($message -match '(?i)forbidden') { $denied = $message }
            $entries.Add([pscustomobject]@{Node=$node.Name; Pool=$node.Pool; Config=$null; Error=$message}) | Out-Null
            continue
        }
        try {
            $config = Get-Value (ConvertFrom-JsonData $result.StdOut) 'kubeletconfig'
            if ($null -eq $config) { throw 'kubeletconfig was not present in the response.' }
            $entries.Add([pscustomobject]@{Node=$node.Name; Pool=$node.Pool; Config=$config; Error=''}) | Out-Null
        } catch {
            $entries.Add([pscustomobject]@{Node=$node.Name; Pool=$node.Pool; Config=$null; Error=$_.Exception.Message}) | Out-Null
        }
    }
    $script:kubeletState = [pscustomobject]@{Entries=@($entries.ToArray()); Denied=$denied; NodeTotal=$nodes.Count}
    return $script:kubeletState
}
function Get-KubeletVerdict {
    param($Config, [string]$Locator)
    switch ($Locator) {
        'AnonymousAuth' {
            $value = Get-Value $Config 'authentication','anonymous','enabled'
            if ($null -eq $value) { return @{Status='Unknown'; Value='not reported'} }
            return @{Status=$(if ([bool]$value) { 'Fail' } else { 'Pass' }); Value=(Format-Evidence $value)}
        }
        'AuthorizationMode' {
            $value = [string](Get-Value $Config 'authorization','mode')
            if (-not $value) { return @{Status='Unknown'; Value='not reported'} }
            return @{Status=$(if ($value -ieq 'AlwaysAllow') { 'Fail' } else { 'Pass' }); Value=$value}
        }
        'ClientCaFile' {
            $value = [string](Get-Value $Config 'authentication','x509','clientCAFile')
            if (-not $value) { return @{Status='Fail'; Value='not set'} }
            return @{Status='Pass'; Value=$value}
        }
        'ReadOnlyPort' {
            $value = Get-Value $Config 'readOnlyPort'
            if ($null -eq $value) { return @{Status='Pass'; Value='0 (field omitted)'} }
            return @{Status=$(if ([int]$value -eq 0) { 'Pass' } else { 'Fail' }); Value=[string]$value}
        }
        'IptablesChains' {
            $value = Get-Value $Config 'makeIPTablesUtilChains'
            if ($null -eq $value) { return @{Status='Unknown'; Value='not reported'} }
            return @{Status=$(if ([bool]$value) { 'Pass' } else { 'Fail' }); Value=(Format-Evidence $value)}
        }
        'EventQps' {
            $value = Get-Value $Config 'eventRecordQPS'
            if ($null -eq $value) { return @{Status='Unknown'; Value='not reported'} }
            return @{Status='ManualReview'; Value=[string]$value}
        }
        'RotateCertificates' {
            $value = Get-Value $Config 'rotateCertificates'
            if ($null -eq $value) { return @{Status='Fail'; Value='false (field omitted)'} }
            return @{Status=$(if ([bool]$value) { 'Pass' } else { 'Fail' }); Value=(Format-Evidence $value)}
        }
        'RotateServerCertificates' {
            $bootstrap = Get-Value $Config 'serverTLSBootstrap'
            $gate = Get-Value $Config 'featureGates','RotateKubeletServerCertificate'
            $text = 'serverTLSBootstrap={0}; featureGate={1}' -f $(if ($null -eq $bootstrap) { 'false (field omitted)' } else { Format-Evidence $bootstrap }), $(if ($null -eq $gate) { 'not set' } else { Format-Evidence $gate })
            if (($null -ne $bootstrap -and [bool]$bootstrap) -or ($null -ne $gate -and [bool]$gate)) { return @{Status='Pass'; Value=$text} }
            if ($null -ne $gate -and -not [bool]$gate) { return @{Status='Fail'; Value=$text} }
            return @{Status='ManualReview'; Value=$text}
        }
        default { throw ('Unknown kubelet setting: ' + $Locator) }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------------------------------------------------
foreach ($control in $catalog) {
    try {
        switch ($control.Kind) {
            'DiagnosticSettings' {
                if (-not $clusterId) { Stop-Unresolved 'The cluster resource ID is not known.' }
                $result = Invoke-AzJson @('monitor', 'diagnostic-settings', 'list', '--resource', $clusterId)
                if (-not $result.Ok) { Stop-Unresolved ('{0} failed: {1}' -f $result.Command, $result.Error) }
                $settings = @(if ($result.Data -is [System.Collections.IDictionary] -and (Test-HasKey $result.Data @('value'))) { Get-List $result.Data 'value' } else { Get-List $result.Data })
                $allCategories = New-Object 'System.Collections.Generic.List[string]'
                $lines = foreach ($setting in $settings) {
                    $enabled = @(Get-List $setting 'logs' | Where-Object { [bool](Get-Value $_ 'enabled') } | ForEach-Object {
                        $category = [string](Get-Value $_ 'category')
                        if (-not $category) { $category = 'group:' + [string](Get-Value $_ 'categoryGroup') }
                        $category
                    })
                    $destinations = New-Object 'System.Collections.Generic.List[string]'
                    if (Get-Value $setting 'workspaceId') { $destinations.Add(('Log Analytics ({0})' -f $(if (Get-Value $setting 'logAnalyticsDestinationType') { Get-Value $setting 'logAnalyticsDestinationType' } else { 'AzureDiagnostics' }))) }
                    if (Get-Value $setting 'storageAccountId') { $destinations.Add('Storage') }
                    if (Get-Value $setting 'eventHubAuthorizationRuleId') { $destinations.Add('Event Hubs') }
                    if (Get-Value $setting 'marketplacePartnerId') { $destinations.Add('Partner solution') }
                    if ($enabled.Count -gt 0 -and $destinations.Count -gt 0) { foreach ($category in $enabled) { $allCategories.Add($category) } }
                    '{0}: logs=[{1}] -> {2}' -f (Get-Value $setting 'name'), ($enabled -join ', '), $(if ($destinations.Count -gt 0) { $destinations -join ', ' } else { 'no destination' })
                }
                $routed = @($allCategories | Sort-Object -Unique)
                if ($routed.Count -eq 0) {
                    Add-Result $control 'Fail' ('{0} diagnostic setting(s); no control plane log category is routed to a destination.' -f $settings.Count) (Format-Items @($lines)) 'Control plane resource logs are not collected until a diagnostic setting routes them.'
                } else {
                    $core = @('kube-apiserver', 'kube-controller-manager')
                    $missing = @($core | Where-Object { $routed -notcontains $_ })
                    if (($routed -notcontains 'kube-audit-admin') -and ($routed -notcontains 'kube-audit')) { $missing += 'kube-audit-admin or kube-audit' }
                    if (@($routed | Where-Object { $_ -match '^group:(allLogs|audit)$' }).Count -gt 0) { $missing = @() }
                    $note = if ($missing.Count -gt 0) { 'Commonly expected categories not routed: ' + ($missing -join ', ') + '. ' } else { 'The commonly expected categories are routed. ' }
                    Add-Result $control 'ManualReview' ('Routed log categories: ' + ($routed -join ', ')) (Format-Items @($lines)) ($note + 'Confirm the categories, destination and retention meet the monitoring requirement, and that records are arriving.')
                }
            }
            'NodeFile' {
                Add-Result $control 'ManualReview' 'Not collected' '' 'File mode and ownership on a node are not exposed through the Kubernetes or Azure APIs, and this script does not start debug or privileged pods. Ask the cluster operator to run the listed command on one node per node pool and record the output.'
            }
            'Kubelet' {
                $state = Get-KubeletState
                $readable = @($state.Entries | Where-Object { $null -ne $_.Config })
                $unreadable = @($state.Entries | Where-Object { $null -eq $_.Config })
                if ($readable.Count -eq 0) {
                    $reason = if ($state.Denied) { 'The current identity is not allowed to read the nodes/proxy subresource. Ask the cluster operator to run the listed command and supply the output. ' + $state.Denied }
                              elseif ($unreadable.Count -gt 0) { 'The kubelet configuration could not be read: ' + $unreadable[0].Error }
                              else { 'No nodes were returned.' }
                    Add-Result $control 'Unknown' 'Not collected' '' $reason
                    continue
                }
                $verdicts = foreach ($entry in $readable) {
                    $verdict = Get-KubeletVerdict $entry.Config $control.Locator
                    [pscustomobject]@{Node=$entry.Node; Pool=$entry.Pool; Status=$verdict.Status; Value=$verdict.Value}
                }
                $verdicts = @($verdicts)
                $statuses = @($verdicts | ForEach-Object { $_.Status })
                $status = if ($statuses -contains 'Fail') { 'Fail' }
                          elseif ($statuses -contains 'Unknown' -or $unreadable.Count -gt 0) { 'Unknown' }
                          elseif ($statuses -contains 'ManualReview') { 'ManualReview' }
                          else { 'Pass' }
                $actual = (@($verdicts | Group-Object Value | Sort-Object Name | ForEach-Object { '{0} on {1} node(s)' -f $_.Name, $_.Count }) -join '; ')
                $listed = if ($control.Locator -eq 'EventQps') { @('Fail', 'Unknown') } else { @('Fail', 'Unknown', 'ManualReview') }
                $notPassing = @($verdicts | Where-Object { $listed -contains $_.Status } | ForEach-Object { '{0} [{1}]: {2}' -f $_.Node, $_.Pool, $_.Value })
                $evidence = '{0} of {1} node(s) read ({2}).' -f $readable.Count, $state.NodeTotal, $(if ($NodeScope -eq 'OnePerPool') { 'one per node pool' } else { 'all nodes' })
                if ($notPassing.Count -gt 0) { $evidence += ' Nodes not passing: ' + (Format-Items $notPassing 20) }
                $notes = New-Object 'System.Collections.Generic.List[string]'
                $notes.Add('Values are the running kubelet configuration, which already reflects command-line flags.')
                if ($unreadable.Count -gt 0) { $notes.Add(('{0} node(s) could not be read: {1}' -f $unreadable.Count, (Format-Items @($unreadable | ForEach-Object { $_.Node + ' (' + $_.Error + ')' }) 5))) }
                switch ($control.Locator) {
                    'EventQps' { $notes.Add('0 removes the rate limit. Confirm any other value suits the event volume of this cluster.') }
                    'RotateServerCertificates' { if ($status -eq 'ManualReview') { $notes.Add('Neither setting is explicit in the running configuration. The feature gate defaults to true; confirm the --rotate-server-certificates argument on a node.') } }
                }
                Add-Result $control $status $actual $evidence ($notes -join ' ')
            }
            'ClusterAdmin' {
                $result = Get-RbacGrants { param($role) if ((Get-ObjectName $role) -eq 'cluster-admin' -and -not (Get-ObjectNamespace $role)) { '*' } }
                $custom = @($result.Grants | Where-Object { -not $_.System })
                $system = @($result.Grants | Where-Object { $_.System })
                $actual = '{0} subject binding(s) outside the platform-managed set; {1} platform-managed.' -f $custom.Count, $system.Count
                $evidence = 'Non-platform: ' + (Format-Items @($custom | ForEach-Object { $_.Text })) + ' || Platform-managed: ' + (Format-Items @($system | ForEach-Object { $_.Text }) 10)
                Add-Result $control 'ManualReview' $actual $evidence ('Confirm that every listed subject needs unrestricted cluster administration. ' + (Get-AzureRbacNote))
            }
            'RbacGrant' {
                $target = $rbacTargets[$control.Locator]
                if ($null -eq $target) { throw ('Unknown RBAC target: ' + $control.Locator) }
                $result = Get-RbacGrants {
                    param($role)
                    $verbs = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($rule in (Get-List $role 'rules')) { foreach ($verb in (Get-RuleMatch $rule $target)) { $verbs.Add($verb) } }
                    if ($verbs.Count -gt 0) { (@($verbs | Sort-Object -Unique) -join ',') }
                }
                $subjectText = switch ($control.Locator) {
                    'Secrets' { 'read access to Secrets' }
                    'CreatePods' { 'permission to create pods' }
                    'BindEscalateImpersonate' { 'the bind, escalate or impersonate verbs' }
                    'CreateStorage' { 'permission to create persistent storage objects' }
                    'NodesProxy' { 'access to nodes/proxy' }
                    'CsrApproval' { 'permission to approve certificate signing requests' }
                    'Webhooks' { 'write access to admission webhook configurations' }
                    'TokenCreate' { 'permission to create service account tokens' }
                }
                $extra = ''
                if ($control.Locator -eq 'Webhooks') {
                    $validating = Get-KubeList 'validatingwebhookconfigurations'
                    $mutating = Get-KubeList 'mutatingwebhookconfigurations'
                    $names = @(@($validating.Items | ForEach-Object { 'Validating/' + (Get-ObjectName $_) }) + @($mutating.Items | ForEach-Object { 'Mutating/' + (Get-ObjectName $_) }))
                    $extra = 'Webhook configurations present: ' + (Format-Items $names 20)
                }
                if ($control.Locator -eq 'BindEscalateImpersonate') { $extra = 'Only rules that name these verbs are matched; roles that use the * verb are covered by the wildcard check.' }
                Add-GrantResult $control $result $subjectText $extra
            }
            'RbacWildcard' {
                $wildcardTest = {
                    param($role)
                    if ([string](Get-Value $role 'metadata','labels','kubernetes.io/bootstrapping') -eq 'rbac-defaults') { return }
                    if ((Get-ObjectName $role) -match '^system:') { return }
                    $where = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($rule in (Get-List $role 'rules')) {
                        if (@(Get-List $rule 'verbs') -contains '*') { $where.Add('verbs') }
                        if (@(Get-List $rule 'resources') -contains '*') { $where.Add('resources') }
                        if (@(Get-List $rule 'apiGroups') -contains '*') { $where.Add('apiGroups') }
                    }
                    if ($where.Count -gt 0) { ('* in ' + (@($where | Sort-Object -Unique) -join ',')) }
                }
                $result = Get-RbacGrants $wildcardTest
                $roleNames = @(@(Get-KubeItems 'clusterroles' | Where-Object { & $wildcardTest $_ } | ForEach-Object { 'ClusterRole/' + (Get-ObjectName $_) }) +
                               @(Get-KubeItems 'roles' | Where-Object { & $wildcardTest $_ } | ForEach-Object { 'Role/' + (Get-ObjectNamespace $_) + '/' + (Get-ObjectName $_) }))
                $actual = '{0} custom role(s) use a wildcard; {1} subject binding(s) reference them.' -f $roleNames.Count, @($result.Grants).Count
                $evidence = 'Roles: ' + (Format-Items $roleNames) + ' || Bindings: ' + (Format-Items @($result.Grants | ForEach-Object { $_.Text }))
                if ($roleNames.Count -eq 0) {
                    Add-Result $control 'Pass' $actual $evidence 'No custom Role or ClusterRole uses a wildcard. Roles created by Kubernetes bootstrapping and roles named system:* are excluded.'
                } else {
                    Add-Result $control 'ManualReview' $actual $evidence 'Replace wildcards with the specific API groups, resources and verbs each role needs, or record why the wildcard is required. Roles created by Kubernetes bootstrapping and roles named system:* are excluded.'
                }
            }
            'DefaultServiceAccount' {
                $pods = @(Get-WorkloadPods)
                $usingDefault = @($pods | Where-Object { (Get-PodServiceAccount $_) -eq 'default' })
                $perNamespace = @($usingDefault | Group-Object { Get-ObjectNamespace $_ } | Sort-Object Name | ForEach-Object { '{0}: {1} pod(s)' -f $_.Name, $_.Count })
                $bindings = New-Object 'System.Collections.Generic.List[string]'
                foreach ($kind in 'clusterrolebindings','rolebindings') {
                    foreach ($binding in (Get-KubeItems $kind)) {
                        foreach ($subject in (Get-List $binding 'subjects')) {
                            if ([string](Get-Value $subject 'kind') -eq 'ServiceAccount' -and [string](Get-Value $subject 'name') -eq 'default' -and -not (Test-SystemNamespace ([string](Get-Value $subject 'namespace')))) {
                                $bindings.Add(('{0} via {1}/{2} -> {3}/{4}' -f (Format-Subject $subject), $(if ($kind -eq 'rolebindings') { 'RoleBinding' } else { 'ClusterRoleBinding' }), (Get-ObjectName $binding), (Get-Value $binding 'roleRef','kind'), (Get-Value $binding 'roleRef','name')))
                            }
                        }
                    }
                }
                $defaults = @(Get-KubeItems 'serviceaccounts' | Where-Object { (Get-ObjectName $_) -eq 'default' -and -not (Test-SystemNamespace (Get-ObjectNamespace $_)) })
                $automount = @($defaults | Where-Object { $null -eq (Get-Value $_ 'automountServiceAccountToken') -or [bool](Get-Value $_ 'automountServiceAccountToken') })
                $actual = '{0} workload pod(s) run as a default service account; {1} role binding(s) name a default service account.' -f $usingDefault.Count, $bindings.Count
                $evidence = 'Pods: ' + (Format-Items $perNamespace) + ' || Bindings: ' + (Format-Items @($bindings.ToArray()))
                $note = '{0} of {1} default service account(s) in workload namespaces do not set automountServiceAccountToken: false.' -f $automount.Count, $defaults.Count
                if ($usingDefault.Count -gt 0 -or $bindings.Count -gt 0) { Add-Result $control 'Fail' $actual $evidence $note }
                else { Add-Result $control 'Pass' $actual $evidence $note }
            }
            'TokenMount' {
                $accounts = @{}
                foreach ($serviceAccount in (Get-KubeItems 'serviceaccounts')) { $accounts[(Get-ObjectNamespace $serviceAccount) + '/' + (Get-ObjectName $serviceAccount)] = Get-Value $serviceAccount 'automountServiceAccountToken' }
                $pods = @(Get-WorkloadPods)
                $mounting = foreach ($pod in $pods) {
                    $key = (Get-ObjectNamespace $pod) + '/' + (Get-PodServiceAccount $pod)
                    $setting = Get-Value $pod 'spec','automountServiceAccountToken'
                    if ($null -eq $setting -and $accounts.ContainsKey($key)) { $setting = $accounts[$key] }
                    if ($null -eq $setting -or [bool]$setting) { $key }
                }
                $mounting = @($mounting)
                $actual = '{0} of {1} workload pod(s) mount a service account token.' -f $mounting.Count, $pods.Count
                $evidence = Format-Items @($mounting | Group-Object | Sort-Object Name | ForEach-Object { '{0}: {1} pod(s)' -f $_.Name, $_.Count })
                if ($mounting.Count -eq 0) { Add-Result $control 'Pass' $actual $evidence 'No workload pod mounts a service account token.' }
                else { Add-Result $control 'ManualReview' $actual $evidence 'Listed as namespace/service account. Confirm each needs to call the Kubernetes API or uses workload identity; otherwise set automountServiceAccountToken: false on the pod or service account.' }
            }
            'PodFlag' {
                $allPods = @(Get-KubeItems 'pods')
                $requiredLevels = if ($control.Locator -eq 'PrivilegeEscalation') { @('restricted') } else { @('baseline', 'restricted') }
                $pattern = switch ($control.Locator) {
                    'Privileged' { '(?i)NoPrivilege$|Privileged' }
                    'HostPID' { '(?i)HostNamespace' }
                    'HostIPC' { '(?i)HostNamespace' }
                    'HostNetwork' { '(?i)HostNetwork' }
                    'PrivilegeEscalation' { '(?i)PrivilegeEscalation' }
                }
                $workloadHits = New-Object 'System.Collections.Generic.List[string]'
                $systemHits = 0; $unsetCount = 0
                foreach ($pod in $allPods) {
                    $namespace = Get-ObjectNamespace $pod; $spec = Get-Value $pod 'spec'
                    $hits = New-Object 'System.Collections.Generic.List[string]'
                    switch ($control.Locator) {
                        'Privileged' { foreach ($container in (Get-AllContainers $spec)) { if ([bool](Get-Value $container 'securityContext','privileged')) { $hits.Add([string](Get-Value $container 'name')) } } }
                        'HostPID' { if ([bool](Get-Value $spec 'hostPID')) { $hits.Add('hostPID') } }
                        'HostIPC' { if ([bool](Get-Value $spec 'hostIPC')) { $hits.Add('hostIPC') } }
                        'HostNetwork' { if ([bool](Get-Value $spec 'hostNetwork')) { $hits.Add('hostNetwork') } }
                        'PrivilegeEscalation' {
                            foreach ($container in (Get-AllContainers $spec)) {
                                $value = Get-Value $container 'securityContext','allowPrivilegeEscalation'
                                if ($null -eq $value) { if (-not (Test-SystemNamespace $namespace)) { $unsetCount++ } }
                                elseif ([bool]$value) { $hits.Add([string](Get-Value $container 'name')) }
                            }
                        }
                    }
                    if ($hits.Count -eq 0) { continue }
                    if (Test-SystemNamespace $namespace) { $systemHits++ }
                    else { $workloadHits.Add(('{0}/{1} ({2})' -f $namespace, (Get-ObjectName $pod), ($hits -join ','))) }
                }
                $psa = Get-PsaSummary
                $unenforced = @($psa.Keys | Where-Object { $requiredLevels -notcontains $psa[$_] })
                $actual = '{0} workload pod(s) affected; {1} pod(s) in platform namespaces affected (not listed); {2} of {3} workload namespace(s) lack an enforcing Pod Security Admission level of {4}.' -f $workloadHits.Count, $systemHits, $unenforced.Count, $psa.Count, ($requiredLevels -join ' or ')
                $evidence = 'Pods: ' + (Format-Items @($workloadHits.ToArray())) + ' || Namespaces without the enforce level: ' + (Format-Items $unenforced 20) + ' || Policy constraints: ' + (Get-ConstraintSummary $pattern)
                $notes = New-Object 'System.Collections.Generic.List[string]'
                if ($control.Locator -eq 'PrivilegeEscalation') { $notes.Add(('{0} workload container(s) leave allowPrivilegeEscalation unset, which permits escalation by default; only an explicit true is counted as affected.' -f $unsetCount)) }
                if ($workloadHits.Count -gt 0) {
                    $notes.Add('Remove the setting from the listed workloads or record an approved exception.')
                    Add-Result $control 'Fail' $actual $evidence ($notes -join ' ')
                } elseif ($psa.Count -gt 0 -and $unenforced.Count -eq 0) {
                    $notes.Add('Every workload namespace enforces a Pod Security Admission level that blocks this setting.')
                    Add-Result $control 'Pass' $actual $evidence ($notes -join ' ')
                } else {
                    $notes.Add('No workload pod uses the setting now, but Pod Security Admission does not block it in every workload namespace. Confirm that Azure Policy, Deployment Safeguards or another admission controller prevents it.')
                    Add-Result $control 'ManualReview' $actual $evidence ($notes -join ' ')
                }
            }
            'CniOverlay' {
                $cluster = Get-Aks
                $plugin = [string](Get-Value $cluster 'networkProfile','networkPlugin'); $mode = [string](Get-Value $cluster 'networkProfile','networkPluginMode')
                $ok = ($plugin -ieq 'azure' -and $mode -ieq 'overlay')
                Add-Result $control $(if ($ok) { 'Pass' } else { 'Fail' }) (Get-NetworkSummary) $aksSource 'The network policy engine and data plane are recorded for context and do not decide this check.'
            }
            'NetworkPolicyNamespaces' {
                $pods = @(Get-WorkloadPods)
                $withPods = @($pods | ForEach-Object { Get-ObjectNamespace $_ } | Sort-Object -Unique)
                $withPolicy = @(Get-KubeItems 'networkpolicies' | ForEach-Object { Get-ObjectNamespace $_ } | Sort-Object -Unique)
                $missing = @($withPods | Where-Object { $withPolicy -notcontains $_ })
                $engine = if ($null -ne $aks) { [string](Get-Value $aks 'networkProfile','networkPolicy') } else { $null }
                $engineText = if ($null -eq $aks) { 'not known in this run' } elseif (-not $engine) { 'none' } else { $engine }
                $actual = '{0} of {1} namespace(s) running workload pods have no NetworkPolicy. Policy engine: {2}.' -f $missing.Count, $withPods.Count, $engineText
                $evidence = 'Namespaces without a NetworkPolicy: ' + (Format-Items $missing)
                $note = 'Only the presence of a NetworkPolicy is tested; whether each policy selects all pods and restricts ingress and egress as intended needs review. Engine-specific policy kinds such as CiliumNetworkPolicy are not counted.'
                if ($withPods.Count -eq 0) { Add-Result $control 'NotApplicable' 'No workload pods were found outside the platform namespaces.' '' $note }
                elseif ($null -ne $aks -and (-not $engine -or $engine -ieq 'none')) { Add-Result $control 'Fail' $actual $evidence ('No network policy engine is enabled, so NetworkPolicy objects are not enforced. ' + $note) }
                elseif ($missing.Count -gt 0) { Add-Result $control 'Fail' $actual $evidence $note }
                else { Add-Result $control 'Pass' $actual $evidence $note }
            }
            'SecretEnv' {
                $hits = New-Object 'System.Collections.Generic.List[string]'
                foreach ($resource in 'deployments','statefulsets','daemonsets','jobs','cronjobs','pods') {
                    foreach ($item in (Get-KubeItems $resource)) {
                        $namespace = Get-ObjectNamespace $item
                        if (Test-SystemNamespace $namespace) { continue }
                        if ($resource -in 'pods','jobs' -and @(Get-List $item 'metadata','ownerReferences').Count -gt 0) { continue }
                        $spec = switch ($resource) {
                            'pods' { Get-Value $item 'spec' }
                            'cronjobs' { Get-Value $item 'spec','jobTemplate','spec','template','spec' }
                            default { Get-Value $item 'spec','template','spec' }
                        }
                        $references = 0
                        foreach ($container in (Get-AllContainers $spec)) {
                            $references += @(Get-List $container 'env' | Where-Object { $null -ne (Get-Value $_ 'valueFrom','secretKeyRef') }).Count
                            $references += @(Get-List $container 'envFrom' | Where-Object { $null -ne (Get-Value $_ 'secretRef') }).Count
                        }
                        if ($references -gt 0) { $hits.Add(('{0} {1}/{2}: {3} reference(s)' -f (Get-Value $item 'kind'), $namespace, (Get-ObjectName $item), $references)) }
                    }
                }
                $actual = '{0} workload(s) expose a Secret through environment variables.' -f $hits.Count
                $note = 'Workload controllers and stand-alone pods in workload namespaces are checked; pods and jobs owned by a controller are not repeated. Variable names and values are not recorded.'
                if ($hits.Count -eq 0) { Add-Result $control 'Pass' $actual '<none>' $note }
                else { Add-Result $control 'Fail' $actual (Format-Items @($hits.ToArray())) ('Each listed workload needs a documented exception or should mount the secret as a file. ' + $note) }
            }
            'ExternalSecrets' {
                $evidence = New-Object 'System.Collections.Generic.List[string]'
                $classes = Get-KubeList 'secretproviderclasses.secrets-store.csi.x-k8s.io'
                if (-not $classes.Ok) { $evidence.Add('SecretProviderClass objects: not readable (' + $classes.Error + ')') }
                elseif ($classes.Missing) { $evidence.Add('SecretProviderClass objects: the resource type is not installed') }
                else { $evidence.Add(('SecretProviderClass objects: {0} ({1})' -f @($classes.Items).Count, (Format-Items @($classes.Items | ForEach-Object { (Get-ObjectNamespace $_) + '/' + (Get-ObjectName $_) }) 15))) }
                $secretTable = Get-KubeTable 'secrets'
                if (-not $secretTable.Ok) { $evidence.Add('Secret inventory: not readable (' + $secretTable.Error + ')') }
                else {
                    # Columns: NAMESPACE NAME TYPE DATA AGE
                    $secretRows = @($secretTable.Rows | Where-Object { $_.Count -ge 3 -and -not (Test-SystemNamespace $_[0]) } | ForEach-Object { [pscustomobject]@{Namespace=$_[0]; Type=$_[2]} })
                    $evidence.Add('Secrets in workload namespaces by type: ' + (Format-Items @($secretRows | Group-Object Type | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }) 15))
                }
                if ($null -ne $aks) {
                    $addon = Get-Value $aks 'addonProfiles','azureKeyvaultSecretsProvider'
                    $evidence.Add(('Key Vault secrets provider add-on: enabled={0}; rotation={1}' -f (Format-Evidence ([bool](Get-Value $addon 'enabled'))), (Format-Evidence (Get-Value $addon 'config','enableSecretRotation'))))
                } else { $evidence.Add('Key Vault secrets provider add-on: cluster properties not available in this run') }
                Add-Result $control 'ManualReview' 'See evidence' ($evidence -join ' || ') 'Secrets were listed in table form (namespace, name and type); their contents were not requested. Confirm that sensitive values originate in an external store, that workloads reach it with a managed or workload identity, and that rotation is handled.'
            }
            'NamespaceInventory' {
                $countBy = {
                    param([string]$Resource)
                    $map = @{}
                    $record = Get-KubeList $Resource
                    if ($record.Ok) { foreach ($item in $record.Items) { $key = Get-ObjectNamespace $item; if ($map.ContainsKey($key)) { $map[$key]++ } else { $map[$key] = 1 } } }
                    return $map
                }
                $bindings = & $countBy 'rolebindings'; $quotas = & $countBy 'resourcequotas'; $policies = & $countBy 'networkpolicies'; $pods = & $countBy 'pods'
                $namespaces = @(Get-WorkloadNamespaces)
                $lines = foreach ($name in $namespaces) {
                    '{0}: pods={1}, roleBindings={2}, quotas={3}, networkPolicies={4}' -f $name, $(if ($pods.ContainsKey($name)) { $pods[$name] } else { 0 }), $(if ($bindings.ContainsKey($name)) { $bindings[$name] } else { 0 }), $(if ($quotas.ContainsKey($name)) { $quotas[$name] } else { 0 }), $(if ($policies.ContainsKey($name)) { $policies[$name] } else { 0 })
                }
                Add-Result $control 'ManualReview' ('{0} namespace(s) outside the platform set.' -f $namespaces.Count) (Format-Items @($lines) 40) ('Confirm each namespace has a defined purpose and owner, and that access, quotas and network policies are scoped to it. ' + (Get-AzureRbacNote))
            }
            'SecurityContext' {
                $pods = @(Get-WorkloadPods)
                $total = 0; $noNonRoot = 0; $noEscalationBlock = 0; $noSeccomp = 0; $noDropAll = 0
                $podHits = New-Object 'System.Collections.Generic.List[string]'
                foreach ($pod in $pods) {
                    $spec = Get-Value $pod 'spec'
                    $podNonRoot = Get-Value $spec 'securityContext','runAsNonRoot'
                    $podSeccomp = [string](Get-Value $spec 'securityContext','seccompProfile','type')
                    $gaps = 0
                    foreach ($container in (Get-AllContainers $spec)) {
                        $total++
                        $nonRoot = Get-Value $container 'securityContext','runAsNonRoot'
                        if ($null -eq $nonRoot) { $nonRoot = $podNonRoot }
                        if ($null -eq $nonRoot -or -not [bool]$nonRoot) { $noNonRoot++; $gaps++ }
                        $escalation = Get-Value $container 'securityContext','allowPrivilegeEscalation'
                        if ($null -eq $escalation -or [bool]$escalation) { $noEscalationBlock++; $gaps++ }
                        $seccomp = [string](Get-Value $container 'securityContext','seccompProfile','type')
                        if (-not $seccomp) { $seccomp = $podSeccomp }
                        if (-not $seccomp -or $seccomp -ieq 'Unconfined') { $noSeccomp++; $gaps++ }
                        $dropped = @(Get-List $container 'securityContext','capabilities','drop' | ForEach-Object { ([string]$_).ToUpperInvariant() })
                        if ($dropped -notcontains 'ALL') { $noDropAll++; $gaps++ }
                    }
                    if ($gaps -gt 0) { $podHits.Add(('{0}/{1}' -f (Get-ObjectNamespace $pod), (Get-ObjectName $pod))) }
                }
                $psa = Get-PsaSummary
                $actual = '{0} workload container(s): runAsNonRoot not true on {1}; allowPrivilegeEscalation not false on {2}; no seccomp profile on {3}; capabilities do not drop ALL on {4}.' -f $total, $noNonRoot, $noEscalationBlock, $noSeccomp, $noDropAll
                $evidence = 'Pods with at least one gap: ' + (Format-Items @($podHits.ToArray()) 25) + ' || Pod Security Admission enforce labels: ' + (Format-Items @($psa.Keys | ForEach-Object { '{0}={1}' -f $_, $psa[$_] }) 25)
                if ($null -ne $aks) { $evidence += ' || Deployment Safeguards level: ' + (Format-Evidence (Get-Value $aks 'safeguardsProfile','level')) }
                if ($total -gt 0 -and ($noNonRoot + $noEscalationBlock + $noSeccomp + $noDropAll) -eq 0) { Add-Result $control 'Pass' $actual $evidence 'Every workload container sets the four tested security context controls.' }
                else { Add-Result $control 'ManualReview' $actual $evidence 'Review the listed gaps against the approved workload baseline. A container image that already runs as a non-root user is still counted until runAsNonRoot is set.' }
            }
            'DefaultNamespace' {
                $found = New-Object 'System.Collections.Generic.List[string]'
                $notes = New-Object 'System.Collections.Generic.List[string]'
                foreach ($resource in 'pods','services','deployments','statefulsets','daemonsets','jobs','cronjobs','ingresses','serviceaccounts') {
                    $record = Get-KubeList $resource
                    if (-not $record.Ok) { $notes.Add(('{0} could not be listed ({1}).' -f $resource, $record.Error)); continue }
                    $names = @($record.Items | Where-Object { (Get-ObjectNamespace $_) -eq 'default' } | ForEach-Object { Get-ObjectName $_ })
                    if ($resource -eq 'services') { $names = @($names | Where-Object { $_ -ne 'kubernetes' }) }
                    if ($resource -eq 'serviceaccounts') { $names = @($names | Where-Object { $_ -ne 'default' }) }
                    foreach ($name in $names) { $found.Add(('{0}/{1}' -f $resource, $name)) }
                }
                foreach ($resource in 'configmaps','secrets') {
                    $record = Get-KubeTable $resource 'default'
                    if (-not $record.Ok) { $notes.Add(('{0} could not be listed ({1}).' -f $resource, $record.Error)); continue }
                    foreach ($name in @($record.Rows | ForEach-Object { $_[0] } | Where-Object { $_ -ne 'kube-root-ca.crt' })) { $found.Add(('{0}/{1}' -f $resource, $name)) }
                }
                $actual = '{0} application resource(s) in the default namespace.' -f $found.Count
                $notes.Add('The kubernetes Service, the default service account and the kube-root-ca.crt ConfigMap are expected and excluded. ConfigMaps and Secrets are listed in table form, so their contents are not requested.')
                if ($found.Count -gt 0) { Add-Result $control 'Fail' $actual (Format-Items @($found.ToArray()) 40) ($notes -join ' ') }
                elseif ($notes.Count -gt 1) { Add-Result $control 'Unknown' $actual '<none>' ($notes -join ' ') }
                else { Add-Result $control 'Pass' $actual '<none>' ($notes -join ' ') }
            }
            'ImageScanning' {
                $pricing = Invoke-AzJson @('security', 'pricing', 'show', '--name', 'Containers')
                $defender = if ($null -ne $aks) { Format-Evidence (Get-Value $aks 'securityProfile','defender','securityMonitoring','enabled') } else { 'cluster properties not available' }
                if (-not $pricing.Ok) { Stop-Unresolved ('{0} failed: {1}. Cluster Defender sensor enabled: {2}.' -f $pricing.Command, $pricing.Error, $defender) }
                $tier = [string](Get-Value $pricing.Data 'pricingTier')
                $extension = @(Get-List $pricing.Data 'extensions') | Where-Object { [string](Get-Value $_ 'name') -ieq 'ContainerRegistriesVulnerabilityAssessments' } | Select-Object -First 1
                $extensionEnabled = [string](Get-Value $extension 'isEnabled')
                $actual = 'Defender for Containers tier={0}; registry vulnerability assessment={1}; cluster Defender sensor enabled={2}.' -f $(if ($tier) { $tier } else { '<absent>' }), $(if ($extensionEnabled) { $extensionEnabled } else { '<absent>' }), $defender
                if ($tier -ieq 'Standard' -and $extensionEnabled -ieq 'true') { Add-Result $control 'Pass' $actual $pricing.Command 'Confirm that findings are being produced for the registries the cluster pulls from, and that they are reviewed.' }
                else { Add-Result $control 'ManualReview' $actual $pricing.Command 'Defender for Containers image scanning is not fully enabled on this subscription. Confirm whether an equivalent third-party scanner covers the registries the cluster pulls from; if not, this is a failure.' }
            }
            { $_ -in 'AcrAccess','AcrPull' } {
                $cluster = Get-Aks
                $kubeletId = [string](Get-Value $cluster 'identityProfile','kubeletidentity','objectId')
                if (-not $kubeletId) { Stop-Unresolved 'The kubelet identity object ID was not present in the cluster properties.' }
                $assigned = Invoke-AzJson @('role', 'assignment', 'list', '--assignee', $kubeletId, '--all')
                if (-not $assigned.Ok) { Stop-Unresolved ('{0} failed: {1}' -f $assigned.Command, $assigned.Error) }
                $assignments = @(Get-List $assigned.Data)
                $registryPattern = '(?i)/providers/Microsoft\.ContainerRegistry/registries/([^/]+)'
                if ($control.Kind -eq 'AcrPull') {
                    $pullRoles = @('AcrPull', 'Container Registry Repository Reader')
                    $broadPattern = '(?i)^(Owner|Contributor|User Access Administrator|AcrPush|AcrDelete|AcrImageSigner|Container Registry .*(Writer|Contributor|Administrator).*)$'
                    $lines = New-Object 'System.Collections.Generic.List[string]'
                    $excess = New-Object 'System.Collections.Generic.List[string]'
                    $registryCount = 0
                    foreach ($assignment in $assignments) {
                        $role = [string](Get-Value $assignment 'roleDefinitionName'); $assignedAt = [string](Get-Value $assignment 'scope')
                        $lines.Add(('{0} @ {1}' -f $role, $assignedAt))
                        if ($assignedAt -match $registryPattern) {
                            $registryCount++
                            if ($pullRoles -notcontains $role) { $excess.Add(('{0} @ {1}' -f $role, $assignedAt)) }
                        } elseif ($role -match $broadPattern) { $excess.Add(('{0} @ {1} (wider scope)' -f $role, $assignedAt)) }
                    }
                    $actual = 'Kubelet identity {0}: {1} role assignment(s), {2} on container registries, {3} beyond pull.' -f $kubeletId, $assignments.Count, $registryCount, $excess.Count
                    $evidence = Format-Items @($lines.ToArray())
                    if ($excess.Count -gt 0) { Add-Result $control 'Fail' $actual $evidence ('Assignments beyond pull: ' + (Format-Items @($excess.ToArray()) 15) + '. A write-capable role at a wider scope also applies to any registry beneath it.') }
                    elseif ($registryCount -eq 0) { Add-Result $control 'ManualReview' $actual $evidence 'No registry role assignment was found for the kubelet identity in the subscriptions visible to this account. Images may come from registries in another subscription or tenant, or be pulled with image pull secrets; confirm how the cluster authenticates to each registry.' }
                    else { Add-Result $control 'Pass' $actual $evidence 'The kubelet identity holds pull-only roles on container registries. Only assignments visible to this account are listed.' }
                } else {
                    $registryIds = @($assignments | ForEach-Object { [string](Get-Value $_ 'scope') } | Where-Object { $_ -match $registryPattern } | ForEach-Object { ($_ -replace '(?i)(/providers/Microsoft\.ContainerRegistry/registries/[^/]+).*$', '$1') } | Sort-Object -Unique)
                    $registries = Invoke-AzJson @('acr', 'list')
                    if (-not $registries.Ok) { Stop-Unresolved ('{0} failed: {1}' -f $registries.Command, $registries.Error) }
                    $used = @()
                    if ($useKube) {
                        $podRecord = Get-KubeList 'pods'
                        if ($podRecord.Ok) { $used = @($podRecord.Items | ForEach-Object { Get-AllContainers (Get-Value $_ 'spec') } | ForEach-Object { Get-ImageRegistry ([string](Get-Value $_ 'image')) } | Sort-Object -Unique) }
                    }
                    $relevant = @(Get-List $registries.Data | Where-Object { ($registryIds -icontains [string](Get-Value $_ 'id')) -or ($used -icontains [string](Get-Value $_ 'loginServer')) })
                    if ($relevant.Count -eq 0) {
                        Add-Result $control 'ManualReview' ('No registry in this subscription is linked to the cluster by a kubelet role assignment or a running image. {0} registr(ies) are visible in the subscription.' -f @(Get-List $registries.Data).Count) (Format-Items @(Get-List $registries.Data | ForEach-Object { [string](Get-Value $_ 'loginServer') }) 15) 'Identify the registries the cluster pulls from (they may be in another subscription) and review their admin account setting and role assignments.'
                        continue
                    }
                    $adminEnabled = New-Object 'System.Collections.Generic.List[string]'
                    $lines = foreach ($registry in $relevant) {
                        $name = [string](Get-Value $registry 'name'); $id = [string](Get-Value $registry 'id')
                        if ([bool](Get-Value $registry 'adminUserEnabled')) { $adminEnabled.Add($name) }
                        $direct = Invoke-AzJson @('role', 'assignment', 'list', '--scope', $id)
                        $roles = if ($direct.Ok) { Format-Items @(Get-List $direct.Data | ForEach-Object { '{0}:{1}:{2}' -f (Get-Value $_ 'roleDefinitionName'), (Get-Value $_ 'principalType'), $(if (Get-Value $_ 'principalName') { Get-Value $_ 'principalName' } else { Get-Value $_ 'principalId' }) }) 15 } else { 'not readable (' + $direct.Error + ')' }
                        '{0}: adminUserEnabled={1}; roleAssignmentMode={2}; publicNetworkAccess={3}; direct assignments=[{4}]' -f $name, (Format-Evidence ([bool](Get-Value $registry 'adminUserEnabled'))), (Format-Evidence (Get-Value $registry 'roleAssignmentMode')), (Format-Evidence (Get-Value $registry 'publicNetworkAccess')), $roles
                    }
                    $actual = '{0} registr(ies) used by the cluster; admin account enabled on {1}.' -f $relevant.Count, $adminEnabled.Count
                    $evidence = (@($lines) -join ' || ')
                    if ($adminEnabled.Count -gt 0) { Add-Result $control 'Fail' $actual $evidence ('The registry admin account is enabled on: ' + ($adminEnabled -join ', ') + '. Assignments inherited from the resource group or subscription are not listed and also need review.') }
                    else { Add-Result $control 'ManualReview' $actual $evidence 'Confirm that only approved identities hold push, delete or administration roles. Assignments inherited from the resource group or subscription are not listed and also need review.' }
                }
            }
            'ApprovedRegistries' {
                $registries = @(Get-WorkloadPods | ForEach-Object { Get-AllContainers (Get-Value $_ 'spec') } | ForEach-Object { Get-ImageRegistry ([string](Get-Value $_ 'image')) } | Group-Object | Sort-Object Name | ForEach-Object { '{0} ({1} container(s))' -f $_.Name, $_.Count })
                $policyAddon = if ($null -ne $aks) { Format-Evidence ([bool](Get-Value $aks 'addonProfiles','azurepolicy','enabled')) } else { 'not known in this run' }
                $constraints = Get-ConstraintSummary '(?i)AllowedImages|AllowedRepos|TrustedRegistr'
                $actual = '{0} registr(ies) supply the images of running workload containers. Azure Policy add-on enabled: {1}.' -f $registries.Count, $policyAddon
                $evidence = 'Registries in use: ' + (Format-Items $registries) + ' || Allowed-image constraints: ' + $constraints
                $note = if ($constraints -like 'none found*') { 'No allowed-image admission constraint was found. Confirm whether another admission controller restricts image sources; if not, this is a failure. ' } else { 'Confirm the constraint denies (not only audits) and that its allowed patterns match the approved registries. ' }
                Add-Result $control 'ManualReview' $actual $evidence ($note + 'Compare the registries in use with the approved list. Images referenced without a registry host are counted as docker.io.')
            }
            'DedicatedServiceAccounts' {
                $pods = @(Get-WorkloadPods)
                $usingDefault = @($pods | Where-Object { (Get-PodServiceAccount $_) -eq 'default' })
                $perAccount = @($pods | Group-Object { (Get-ObjectNamespace $_) + '/' + (Get-PodServiceAccount $_) } | Sort-Object Name | ForEach-Object { '{0}: {1} pod(s)' -f $_.Name, $_.Count })
                $annotated = @(Get-KubeItems 'serviceaccounts' | Where-Object { $null -ne (Get-Value $_ 'metadata','annotations','azure.workload.identity/client-id') })
                $labelled = @($pods | Where-Object { [string](Get-Value $_ 'metadata','labels','azure.workload.identity/use') -eq 'true' })
                $identityText = if ($null -ne $aks) { 'OIDC issuer enabled={0}; workload identity enabled={1}' -f (Format-Evidence ([bool](Get-Value $aks 'oidcIssuerProfile','enabled'))), (Format-Evidence ([bool](Get-Value $aks 'securityProfile','workloadIdentity','enabled'))) } else { 'cluster identity settings not known in this run' }
                $actual = '{0} of {1} workload pod(s) run as a default service account. {2}.' -f $usingDefault.Count, $pods.Count, $identityText
                $evidence = 'Service accounts in use: ' + (Format-Items $perAccount) + (' || Service accounts annotated for workload identity: {0}; pods labelled for workload identity: {1}' -f $annotated.Count, $labelled.Count)
                if ($usingDefault.Count -gt 0) { Add-Result $control 'Fail' $actual $evidence 'Give each workload that runs as default its own service account.' }
                else { Add-Result $control 'ManualReview' $actual $evidence 'No workload pod runs as a default service account. Confirm that each service account is used by a single workload, has least-privilege bindings, and that workloads reaching Azure resources use workload identity.' }
            }
            'Kms' {
                $cluster = Get-Aks
                $infrastructure = [string](Get-Value $cluster 'securityProfile','kubernetesResourceObjectEncryptionProfile','infrastructureEncryption')
                $legacy = [bool](Get-Value $cluster 'securityProfile','azureKeyVaultKms','enabled')
                $actual = 'infrastructureEncryption={0}; azureKeyVaultKms.enabled={1}; keyId={2}; keyVaultNetworkAccess={3}' -f $(if ($infrastructure) { $infrastructure } else { '<absent>' }), (Format-Evidence $legacy), (Format-Evidence (Get-Value $cluster 'securityProfile','azureKeyVaultKms','keyId')), (Format-Evidence (Get-Value $cluster 'securityProfile','azureKeyVaultKms','keyVaultNetworkAccess'))
                if ($infrastructure -ieq 'Enabled') {
                    Add-Result $control 'Pass' $actual $aksSource $(if ($legacy) { 'A customer-managed key is configured; confirm the key is enabled, unexpired and reachable by the cluster.' } else { '' })
                } elseif ($legacy) {
                    Add-Result $control 'ManualReview' $actual $aksSource 'Key Vault KMS is enabled without the infrastructure encryption value, which suggests the earlier KMS experience. Confirm the key is enabled, unexpired and reachable, and assess migration to the current experience.'
                } elseif (-not (Test-HasKey $cluster @('securityProfile','kubernetesResourceObjectEncryptionProfile'))) {
                    Add-Result $control 'Unknown' $actual $aksSource 'The cluster properties returned by this az version do not include kubernetesResourceObjectEncryptionProfile, so the current KMS setting cannot be read. Update the Azure CLI and re-run, or check the setting in the portal. The earlier Key Vault KMS setting is not enabled.'
                } else {
                    Add-Result $control 'Fail' $actual $aksSource 'KMS encryption of Kubernetes Secrets is not enabled; only platform encryption at rest applies.'
                }
            }
            'ApiEndpoint' {
                $cluster = Get-Aks
                $private = [bool](Get-Value $cluster 'apiServerAccessProfile','enablePrivateCluster')
                $ranges = @(Get-List $cluster 'apiServerAccessProfile','authorizedIpRanges' | ForEach-Object { [string]$_ })
                $actual = 'enablePrivateCluster={0}; authorizedIpRanges={1}; vnetIntegration={2}' -f (Format-Evidence $private), $(if ($ranges.Count -gt 0) { $ranges -join ', ' } else { '<none>' }), (Format-Evidence (Get-Value $cluster 'apiServerAccessProfile','enableVnetIntegration'))
                if ($private) { Add-Result $control 'Pass' $actual $aksSource 'The API server is reached over private networking; authorised IP ranges do not apply to a private cluster.' }
                elseif ($ranges.Count -eq 0) { Add-Result $control 'Fail' $actual $aksSource 'The public API server endpoint accepts connections from any address.' }
                elseif (@($ranges | Where-Object { $_ -match '^0\.0\.0\.0/0$|/0$' }).Count -gt 0) { Add-Result $control 'Fail' $actual $aksSource 'The authorised IP ranges include a range that matches every address.' }
                else { Add-Result $control 'Pass' $actual $aksSource 'The public endpoint is limited to the listed ranges. Confirm that each range is an approved administrator or egress address.' }
            }
            'PrivateCluster' {
                $cluster = Get-Aks
                $private = [bool](Get-Value $cluster 'apiServerAccessProfile','enablePrivateCluster')
                $fqdnSetting = Get-Value $cluster 'apiServerAccessProfile','enablePrivateClusterPublicFqdn'
                if ($null -eq $fqdnSetting) { $fqdnSetting = Get-Value $cluster 'apiServerAccessProfile','enablePublicFqdn' }
                $actual = 'enablePrivateCluster={0}; public FQDN enabled={1}; privateDnsZone={2}' -f (Format-Evidence $private), (Format-Evidence $fqdnSetting), (Format-Evidence (Get-Value $cluster 'apiServerAccessProfile','privateDnsZone'))
                if (-not $private) { Add-Result $control 'Fail' $actual $aksSource 'The cluster is not a private cluster.' }
                elseif ($null -eq $fqdnSetting) { Add-Result $control 'Unknown' $actual $aksSource 'The cluster is private, but the public FQDN setting was not present in the cluster properties. A private cluster publishes a public FQDN unless it is explicitly disabled; check the setting in the portal.' }
                elseif ([bool]$fqdnSetting) { Add-Result $control 'Fail' $actual $aksSource 'The cluster is private but still publishes a public DNS name for the API server. The name resolves to a private address; this fails only the stricter requirement that no public name exists.' }
                else { Add-Result $control 'Pass' $actual $aksSource }
            }
            'PrivateNodes' {
                $cluster = Get-Aks
                $pools = @(Get-List $cluster 'agentPoolProfiles')
                $lines = @($pools | ForEach-Object { '{0} ({1}): enableNodePublicIp={2}' -f (Get-Value $_ 'name'), (Get-Value $_ 'mode'), (Format-Evidence ([bool](Get-Value $_ 'enableNodePublicIp'))) })
                $public = @($pools | Where-Object { [bool](Get-Value $_ 'enableNodePublicIp') } | ForEach-Object { [string](Get-Value $_ 'name') })
                $actual = '{0} of {1} node pool(s) assign public IP addresses to nodes.' -f $public.Count, $pools.Count
                if ($pools.Count -eq 0) { Add-Result $control 'Unknown' $actual '' 'No node pools were present in the cluster properties.' }
                elseif ($public.Count -gt 0) { Add-Result $control 'Fail' $actual (Format-Items $lines) ('Node pools with public node IPs: ' + ($public -join ', ') + '.') }
                else { Add-Result $control 'Pass' $actual (Format-Items $lines) }
            }
            'NetworkPolicyEngine' {
                $cluster = Get-Aks
                $engine = [string](Get-Value $cluster 'networkProfile','networkPolicy')
                $dataplane = [string](Get-Value $cluster 'networkProfile','networkDataplane')
                if (-not $engine -or $engine -ieq 'none') { Add-Result $control 'Fail' (Get-NetworkSummary) $aksSource 'No network policy engine is enabled, so pod traffic is unrestricted and NetworkPolicy objects have no effect.' }
                else {
                    $note = switch -Regex ($engine) {
                        '^(?i)azure$' { 'Azure Network Policy Manager is configured. Microsoft has announced its retirement on Linux nodes for 30 September 2028, so treat it as transitional and plan a move to Cilium.' }
                        '^(?i)cilium$' { if ($dataplane -ieq 'cilium') { 'Cilium policy with the Cilium data plane.' } else { 'Cilium policy is set but the data plane is not reported as cilium; confirm the configuration.' } }
                        default { 'Confirm the engine is the one approved for this environment.' }
                    }
                    Add-Result $control 'Pass' (Get-NetworkSummary) $aksSource $note
                }
            }
            'ExternalTls' {
                $ingresses = @(Get-KubeItems 'ingresses' | Where-Object { -not (Test-SystemNamespace (Get-ObjectNamespace $_)) })
                $noTls = @($ingresses | Where-Object { @(Get-List $_ 'spec','tls').Count -eq 0 } | ForEach-Object { '{0}/{1} (hosts: {2})' -f (Get-ObjectNamespace $_), (Get-ObjectName $_), ((@(Get-List $_ 'spec','rules' | ForEach-Object { [string](Get-Value $_ 'host') } | Where-Object { $_ }) -join ', ')) })
                $gatewayRecord = Get-KubeList 'gateways.gateway.networking.k8s.io'
                $gateways = @()
                if ($gatewayRecord.Ok) {
                    $gateways = @($gatewayRecord.Items | ForEach-Object {
                        $gateway = $_
                        '{0}/{1}: {2}' -f (Get-ObjectNamespace $gateway), (Get-ObjectName $gateway), ((@(Get-List $gateway 'spec','listeners' | ForEach-Object { '{0}:{1}' -f (Get-Value $_ 'protocol'), (Get-Value $_ 'port') }) -join ', '))
                    })
                }
                $services = @(Get-KubeItems 'services' | Where-Object { [string](Get-Value $_ 'spec','type') -eq 'LoadBalancer' -and -not (Test-SystemNamespace (Get-ObjectNamespace $_)) })
                $serviceLines = @($services | ForEach-Object {
                    $internal = [string](Get-Value $_ 'metadata','annotations','service.beta.kubernetes.io/azure-load-balancer-internal')
                    '{0}/{1} ({2}; ports {3})' -f (Get-ObjectNamespace $_), (Get-ObjectName $_), $(if ($internal -ieq 'true') { 'internal' } else { 'public' }), ((@(Get-List $_ 'spec','ports' | ForEach-Object { [string](Get-Value $_ 'port') }) -join ','))
                })
                $actual = '{0} Ingress(es), {1} without a TLS section; {2} Gateway(s); {3} LoadBalancer Service(s) in workload namespaces.' -f $ingresses.Count, $noTls.Count, $gateways.Count, $services.Count
                $evidence = 'Ingresses without TLS: ' + (Format-Items $noTls 20) + ' || Gateway listeners: ' + (Format-Items $gateways 20) + ' || LoadBalancer Services: ' + (Format-Items $serviceLines 20)
                $note = if (-not $gatewayRecord.Ok) { 'Gateway objects could not be listed (' + $gatewayRecord.Error + '). ' } else { '' }
                if ($ingresses.Count -eq 0 -and $gateways.Count -eq 0 -and $services.Count -eq 0 -and $gatewayRecord.Ok) {
                    Add-Result $control 'NotApplicable' $actual $evidence 'No Ingress, Gateway or LoadBalancer Service was found in workload namespaces. Entry points in platform namespaces, such as a shared ingress controller, are not listed.'
                } else {
                    Add-Result $control 'ManualReview' $actual $evidence ($note + 'Whether an entry point is reachable from outside depends on the controller and network path, which this check cannot see. For each external hostname confirm an HTTPS or TLS listener, a valid and matching certificate, and that plain HTTP is disabled or redirected. Certificates and Secret contents are not read.')
                }
            }
            { $_ -in 'EntraRbac','EntraAuthz' } {
                $cluster = Get-Aks
                $managed = [bool](Get-Value $cluster 'aadProfile','managed')
                $azureRbac = [bool](Get-Value $cluster 'aadProfile','enableAzureRbac')
                $kubeRbac = [bool](Get-Value $cluster 'enableRbac')
                $localDisabled = [bool](Get-Value $cluster 'disableLocalAccounts')
                $groups = @(Get-List $cluster 'aadProfile','adminGroupObjectIds' | ForEach-Object { [string]$_ })
                $tenant = [string](Get-Value $cluster 'aadProfile','tenantId')
                $accountTenant = if ($null -ne $account) { [string](Get-Value $account 'tenantId') } else { '' }
                $actual = 'managedEntra={0}; kubernetesRbac={1}; azureRbac={2}; localAccountsDisabled={3}; adminGroupObjectIds={4}; tenantId={5}' -f (Format-Evidence $managed), (Format-Evidence $kubeRbac), (Format-Evidence $azureRbac), (Format-Evidence $localDisabled), $(if ($groups.Count -gt 0) { $groups -join ', ' } else { '<none>' }), $(if ($tenant) { $tenant } else { '<absent>' })
                $localNote = if ($localDisabled) { 'Local accounts are disabled.' } else { 'Local accounts are enabled, so the --admin credential path bypasses Entra sign-in; this fails the check where all human access must use Entra ID.' }
                if (-not $managed) { Add-Result $control 'Fail' $actual $aksSource ('Managed Microsoft Entra integration is not enabled. ' + $localNote); continue }
                if ($control.Kind -eq 'EntraRbac') {
                    if (-not $kubeRbac) { Add-Result $control 'Fail' $actual $aksSource ('Kubernetes RBAC is not enabled. ' + $localNote) }
                    elseif ($azureRbac) { Add-Result $control 'ManualReview' $actual $aksSource ('This cluster uses Microsoft Entra ID authorisation (Azure role assignments) for the Kubernetes API, which is the alternative to the model this check describes. Confirm which model the organisation requires; the companion check covers the model in use. ' + $localNote) }
                    else { Add-Result $control 'ManualReview' $actual $aksSource ('The configuration matches Entra sign-in with Kubernetes RBAC. Confirm each admin group object ID is approved and its membership is limited, and review the RoleBindings and ClusterRoleBindings for Entra users and groups. ' + $localNote) }
                } else {
                    $tenantNote = if ($tenant -and $accountTenant) { if ($tenant -ieq $accountTenant) { 'The cluster tenant matches the signed-in tenant. ' } else { ('The cluster tenant differs from the signed-in tenant ({0}); confirm it matches the subscription tenant. ' -f $accountTenant) } } else { '' }
                    if (-not $azureRbac) { Add-Result $control 'ManualReview' $actual $aksSource ('This cluster uses Kubernetes RBAC for authorisation, which is the alternative to the model this check describes. Confirm which model the organisation requires; the companion check covers the model in use. ' + $localNote); continue }
                    $evidence = $aksSource
                    if ($clusterId -and $useAzure -and $azPath) {
                        $roles = Invoke-AzJson @('role', 'assignment', 'list', '--scope', $clusterId, '--include-inherited')
                        if ($roles.Ok) {
                            $lines = @(Get-List $roles.Data | Where-Object { [string](Get-Value $_ 'roleDefinitionName') -match '(?i)Azure Kubernetes Service|^Owner$|^Contributor$' } | ForEach-Object { '{0}:{1}:{2} @ {3}' -f (Get-Value $_ 'roleDefinitionName'), (Get-Value $_ 'principalType'), $(if (Get-Value $_ 'principalName') { Get-Value $_ 'principalName' } else { Get-Value $_ 'principalId' }), $(if ([string](Get-Value $_ 'scope') -ieq $clusterId) { 'cluster' } else { 'inherited' }) })
                            $evidence = 'Role assignments that reach the cluster: ' + (Format-Items $lines)
                        } else { $evidence = 'Role assignments not readable: ' + $roles.Error }
                    }
                    Add-Result $control 'ManualReview' $actual $evidence ('The configuration matches Entra ID authorisation for the Kubernetes API. ' + $tenantNote + 'Confirm each principal holds only the Azure Kubernetes Service RBAC role it needs, including assignments inherited from above the cluster and any custom roles. ' + $localNote)
                }
            }
            default { throw ('Unsupported check kind: ' + $control.Kind) }
        }
    } catch {
        $message = [string]$_.Exception.Message
        if ($message.StartsWith('UNRESOLVED: ')) { Add-Result $control 'Unknown' 'Not collected' '' $message.Substring(12) }
        else { Add-Result $control 'Error' '' '' $message }
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------------------------------------------------
$csvRows = foreach ($row in $rows) {
    $safe = [ordered]@{}
    foreach ($property in (ConvertTo-SpreadsheetRow $row).PSObject.Properties) {
        $safe[$property.Name] = ConvertTo-SafeCsvCell $property.Value
    }
    [pscustomobject]$safe
}
$stream = $null; $writer = $null
try {
    $stream = [IO.File]::Open($csvPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $writer = New-Object IO.StreamWriter ($stream, (New-Object Text.UTF8Encoding $true))
    $csvRows | ConvertTo-Csv -NoTypeInformation | ForEach-Object { $writer.WriteLine($_) }
    $writer.Flush()
} finally {
    if ($null -ne $writer) { $writer.Dispose() } elseif ($null -ne $stream) { $stream.Dispose() }
}
Write-Host ('Audit complete: {0}' -f $csvPath)
Write-Host ('Cluster: {0}; Kubernetes version: {1}; kubectl context: {2}' -f $ClusterName, $(if ($kubeVersion) { $kubeVersion } else { 'not read' }), $(if ($kubeContextName) { $kubeContextName } else { 'not used' }))
Write-Host ('Selected audit profile: {0}; scope: {1}; checks run: {2}' -f $Profile, $Scope, $catalog.Count)
$rows | Group-Object Status | Sort-Object Name | ForEach-Object { Write-Host ('{0}: {1}' -f $_.Name, $_.Count) }
Write-Host 'Unknown, Error and ManualReview rows are unresolved; they are not passes.'

Write-Host 'Area results: Pass / (Pass + Fail), with each check counted once; unresolved results are excluded from this percentage.'
Get-AreaSummary @($rows.ToArray()) | ForEach-Object {
    $pct = if ($null -eq $_.AssessedPassPercent) { 'N/A' } else { '{0:N1}%' -f $_.AssessedPassPercent }
    Write-Host ('{0}: {1} ({2} pass, {3} fail; {4} unresolved, {5} excluded)' -f $_.Area, $pct, $_.Pass, $_.Fail, $_.Unresolved, $_.NotApplicable)
}
