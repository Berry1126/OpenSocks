param(
    [Parameter(Mandatory=$true)][string]$InFile,
    [Parameter(Mandatory=$true)][string]$OutFile,
    # For another release supply its independently verified official SHA-256.
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedSha256 = '19b84846e7ec8b87d9a1126dde88cd2476b710f06b926e9bcc25ae0002cb73c0'
)

$ErrorActionPreference = "Stop"

function Get-Be32([byte[]]$b, [int]$o) {
    return ([uint32]$b[$o] -shl 24) -bor ([uint32]$b[$o+1] -shl 16) -bor ([uint32]$b[$o+2] -shl 8) -bor [uint32]$b[$o+3]
}
function Set-Be32([byte[]]$b, [int]$o, [uint32]$v) {
    $b[$o]   = [byte](($v -shr 24) -band 0xff)
    $b[$o+1] = [byte](($v -shr 16) -band 0xff)
    $b[$o+2] = [byte](($v -shr 8) -band 0xff)
    $b[$o+3] = [byte]($v -band 0xff)
}

$salt = [byte[]](0x7a,0x2b,0x15,0xed,0x9b,0x98,0x59,0x6d,0xe5,0x04,0xab,0x44,0xac,0x2a,0x9f,0x4e)
function Get-SafeLoaderDigest([byte[]]$Bytes) {
    $md5 = [Security.Cryptography.MD5]::Create()
    try {
        $null = $md5.TransformBlock($salt, 0, $salt.Length, $null, 0)
        $null = $md5.TransformFinalBlock($Bytes, 0x14, $Bytes.Length - 0x14)
        return ,$md5.Hash
    } finally { $md5.Dispose() }
}

$InFile = (Resolve-Path -LiteralPath $InFile).ProviderPath
$OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
if ($InFile -eq $OutFile) { throw "Use a separate output file" }
$b = [IO.File]::ReadAllBytes($InFile)
if ($b.Length -lt 0x2014) { throw "Truncated factory image" }
if ([BitConverter]::ToString((Get-SafeLoaderDigest $b)) -ne [BitConverter]::ToString($b, 4, 16)) {
    throw "Invalid SafeLoader MD5"
}
$sha = [Security.Cryptography.SHA256]::Create()
try { $actual = [BitConverter]::ToString($sha.ComputeHash($b)).Replace('-', '') }
finally { $sha.Dispose() }
if ($actual -ne $ExpectedSha256) { throw "Input SHA-256 mismatch. Check the official factory image and release." }

$imageSize = Get-Be32 $b 0
if ($imageSize -ne $b.Length) { throw "Image size field 0x$($imageSize.ToString('X')) != file length 0x$($b.Length.ToString('X'))" }

# TP-Link SafeLoader factory image: 0x14 preamble, 0x800 fwup-ptn table at 0x1014
$tableOffset = 0x1014
$tableSize   = 0x800
$tableText   = [Text.Encoding]::ASCII.GetString($b, $tableOffset, $tableSize)
$rx = [regex]'fwup-ptn (?<name>\S+) base 0x(?<base>[0-9a-fA-F]+) size 0x(?<size>[0-9a-fA-F]+)\t\r\n'
$entries = @()
foreach ($m in $rx.Matches($tableText)) {
    $entries += [pscustomobject]@{
        Name = $m.Groups['name'].Value
        Base = [Convert]::ToUInt32($m.Groups['base'].Value, 16)
        Size = [Convert]::ToUInt32($m.Groups['size'].Value, 16)
        MatchIndex = $m.Index
        MatchLength = $m.Length
    }
}
if (($entries.Name -join ',') -cne 'partition-table,soft-version,support-list,os-image,file-system,extra-para') {
    throw "Unexpected AX23 partition layout"
}
$nextBase = $tableSize
foreach ($entry in $entries) {
    if ($entry.Base -ne $nextBase -or $entry.Size -eq 0) { throw "Invalid partition offset or size" }
    $nextBase += [long]$entry.Size
}
if ($tableOffset + $nextBase -ne $b.Length) { throw "Invalid partition bounds" }

$sl = $entries | Where-Object { $_.Name -eq 'support-list' }
if (-not $sl) { throw "No support-list entry" }
$slPartOff = $tableOffset + [int]$sl.Base
$slDataLen = Get-Be32 $b $slPartOff
if ([long]$slDataLen + 9 -ne $sl.Size) { throw "Invalid support-list length" }
$slDataOff = $slPartOff + 8
$supportText = [Text.Encoding]::ASCII.GetString($b, $slDataOff, [int]$slDataLen)
if (-not $supportText.StartsWith("SupportList:`n")) { throw "support-list does not start with SupportList" }
if (-not $supportText.Contains("{product_name:Archer AX23,product_ver:1.0,special_id:4A500000}"+[char]10)) {
    throw "Missing Archer AX23 v1 JP support entry"
}
if ($supportText -match 'Archer AX23V') { throw "Image already contains Archer AX23V" }

# Parse flash partition table to know the support-list partition size
$partText = [Text.Encoding]::ASCII.GetString($b, 0x1814, 0x800)
$pm = [regex]::Match($partText, 'partition support-list base 0x(?<base>[0-9a-fA-F]+) size 0x(?<size>[0-9a-fA-F]+)')
if (-not $pm.Success) { throw "Could not find support-list flash partition" }
$flashSlSize = [Convert]::ToUInt32($pm.Groups['size'].Value, 16)

$line = "{product_name:Archer AX23V,product_ver:1.0,special_id:4A500000}`n"
$lineBytes = [Text.Encoding]::ASCII.GetBytes($line)
$newDataLen = [int]$slDataLen + $lineBytes.Length
$newPartSize = $newDataLen + 9
if ($newPartSize -gt $flashSlSize) { throw "Patched support-list ($newPartSize) exceeds flash partition ($flashSlSize)" }

# Build new image: insert the line at the end of the support-list data
$insertAt = $slDataOff + [int]$slDataLen
$new = New-Object byte[] ($b.Length + $lineBytes.Length)
[Array]::Copy($b, 0, $new, 0, $insertAt)
[Array]::Copy($lineBytes, 0, $new, $insertAt, $lineBytes.Length)
[Array]::Copy($b, $insertAt, $new, $insertAt + $lineBytes.Length, $b.Length - $insertAt)

Set-Be32 $new $slPartOff ([uint32]$newDataLen)
Set-Be32 $new 0 ([uint32]$new.Length)

# Update fwup-ptn table: support-list size grows, subsequent bases shift
$sb = New-Object System.Text.StringBuilder
foreach ($e in $entries) {
    $base = [uint32]$e.Base
    $size = [uint32]$e.Size
    if ($e.Name -eq 'support-list') {
        $size = [uint32]$newPartSize
    } elseif ($e.Base -gt $sl.Base) {
        $base = [uint32]($e.Base + $lineBytes.Length)
    }
    [void]$sb.Append(("fwup-ptn {0} base 0x{1:x5} size 0x{2:x5}`t`r`n" -f $e.Name, $base, $size))
}
$newTable = [Text.Encoding]::ASCII.GetBytes($sb.ToString())
if ($newTable.Length -gt $tableSize) { throw "New fwup-ptn table too large" }
[Array]::Clear($new, $tableOffset, $tableSize)
[Array]::Copy($newTable, 0, $new, $tableOffset, $newTable.Length)

[Array]::Copy((Get-SafeLoaderDigest $new), 0, $new, 0x04, 16)

[IO.File]::WriteAllBytes($OutFile, $new)

Write-Host ("Patched: {0}" -f $OutFile)
Write-Host ("  support-list: {0} -> {1} bytes (flash partition {2})" -f $slDataLen, $newDataLen, $flashSlSize)
Write-Host ("  image size  : 0x{0:X} -> 0x{1:X}" -f $b.Length, $new.Length)
Write-Host ("  sha256      : {0}" -f (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash)
