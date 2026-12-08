$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8

try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    switch ($request.operation) {
        'channels' {
            foreach ($name in $request.channels) {
                try {
                    $log = Get-WinEvent -ListLog $name -ErrorAction Stop
                    [Console]::WriteLine((@{name=$name; enabled=$log.IsEnabled} | ConvertTo-Json -Compress))
                } catch {
                    [Console]::WriteLine((@{name=$name; enabled=$false; reason=$_.Exception.Message} | ConvertTo-Json -Compress))
                }
            }
        }
        'hash' {
            $hash = Get-FileHash -LiteralPath $request.path -Algorithm SHA256
            [Console]::WriteLine($hash.Hash)
        }
        'read' {
            # FilterHashtable treats Path as a wildcard. Escape literal evidence paths.
            $filter = @{Path=[Management.Automation.WildcardPattern]::Escape($request.path)}
            try {
                Get-WinEvent -FilterHashtable $filter -MaxEvents $request.limit -ErrorAction Stop |
                    ForEach-Object { [Console]::WriteLine((ConvertTo-Json -InputObject $_.ToXml() -Compress)) }
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
            }
        }
        default { throw 'Unsupported evidence operation.' }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
